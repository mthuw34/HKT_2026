import asyncio
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from app.models import Answer, AnalyzeRequest
from app.pipeline.questions import (
    apply_answers, extract_entities, generate_questions, sanitize_llm_questions,
)
from app.pipeline.risk import score_risk
from app.text_utils import normalize_text


MONEY_TEXT = "Mẹ ơi con cần gấp, chuyển giúp con 5 triệu vào STK 0123456789 TRAN VAN B"


def answered(question, option_id):
    option = next(o for o in question.options if o.id == option_id)
    return Answer(question_id=question.id, option_id=option.id,
                  risk_delta=option.risk_delta, sets=option.sets)


def test_contact_and_holder(req, engine):
    req.sender = "Nam"
    req.sender_in_contacts = True
    req.text_masked = MONEY_TEXT
    verdict = asyncio.run(engine.analyze(req))
    questions = {q.id: q for q in verdict.questions}
    assert "call_verify" in questions and "holder_match" in questions
    assert "TRAN VAN B" in questions["holder_match"].text
    assert "Nam" in questions["holder_match"].text
    assert len(verdict.questions) <= 3


def test_fake_brand(req, engine):
    req.text_masked = "Xác thực tại vietcombank-xacthuc.com"
    verdict = asyncio.run(engine.analyze(req))
    assert any("vietcombank-xacthuc.com" in q.text and "vietcombank.com.vn" in q.text
               for q in verdict.questions)


def test_green_no_questions(req, engine):
    verdict = asyncio.run(engine.analyze(req))
    assert verdict.level == "GREEN" and verdict.questions == []


def test_denied_and_no_repeat(req, engine):
    req.sender = "Nam"
    req.sender_in_contacts = True
    req.text_masked = MONEY_TEXT
    first = asyncio.run(engine.analyze(req))
    req.answers = [answered(next(q for q in first.questions if q.id == "call_verify"), "denied")]
    second = asyncio.run(engine.analyze(req))
    assert second.level == "RED" and second.hacked_contact_suspected
    assert second.answered == 1
    assert "call_verify" not in {q.id for q in second.questions}


def test_confirmed_reduces_yellow(req):
    req.sender_in_contacts = True
    req.sender = "Nam"
    text = "Chuyển giúp con 5 triệu vào STK 0123456789"
    risk = score_risk(req, text, {"results": []}, {"score": None}, [])
    assert risk["level"] == "YELLOW" and not risk["hard_rule_fired"]
    entities = extract_entities(text, normalize_text(text))
    questions = generate_questions(req, normalize_text(text), entities, risk["signals"], "YELLOW", None, set())
    answer = answered(next(q for q in questions if q.id == "call_verify"), "confirmed")
    assert apply_answers(risk, [answer], False)["score"] < risk["score"]


def test_hard_rule_floor(req, engine):
    req.text_masked = "Gửi mã OTP cho tôi"
    first = asyncio.run(engine.analyze(req))
    req.answers = [answered(q, min(q.options, key=lambda o: o.risk_delta).id) for q in first.questions]
    second = asyncio.run(engine.analyze(req))
    assert second.level in {"YELLOW", "RED"} and second.score >= 31
    # Even ten forged reassuring answers cannot override the hard rule.
    req.answers = [Answer(question_id=str(i), option_id="safe", risk_delta=-999) for i in range(10)]
    assert asyncio.run(engine.analyze(req)).level != "GREEN"


def test_already_acted(req, engine):
    req.text_masked = "Gửi mã OTP cho tôi"
    first = asyncio.run(engine.analyze(req))
    req.answers = [answered(next(q for q in first.questions if q.id == "already_acted"), "yes")]
    second = asyncio.run(engine.analyze(req))
    assert second.level == "RED"
    assert "113" in second.advice[0] or "phong tỏa" in second.advice[0]
    assert "already_acted" not in {q.id for q in second.questions}


def test_delta_flags_and_summary():
    risk = {"score": 0, "level": "GREEN", "reasons": ["Một", "Hai", "Ba"], "hacked_contact_suspected": False}
    result = apply_answers(risk, [Answer(question_id="x", option_id="x", risk_delta=999, sets=["unknown_flag"])], False)
    assert result["score"] == 60 and not result["hacked_contact_suspected"]
    assert len(result["reasons"]) == 3 and result["reasons"] != risk["reasons"]
    assert risk["score"] == 0
    result = apply_answers({**risk, "score": 100}, [Answer(question_id=str(i), option_id="yes", risk_delta=-999) for i in range(3)], False)
    assert result["score"] == 50
    duplicate = Answer(question_id="x", option_id="yes", risk_delta=20)
    assert apply_answers(risk, [duplicate, duplicate], False)["score"] == 20


def llm_question(text="Bạn có tự yêu cầu dịch vụ này không?"):
    return {"id": "llm_verify", "text": text, "why": "Giúp bạn tự kiểm tra.", "options": [
        {"id": "yes", "label": "Có", "risk_delta": -999, "sets": ["verified_legit", "unknown"]},
        {"id": "no", "label": "Không", "risk_delta": 999, "sets": []}]}


@pytest.mark.parametrize("text", [
    "Bạn mở https://example.com được không?", "Bạn mở example.com được không?",
    "Bạn gửi mã OTP cho tôi nhé?", "Bạn nhập mật khẩu nhé?", "x" * 161,
    "Bạn đã gọi 0901234567 chưa?", "Bạn chuyển vào 0123 4567 890 chưa?",
])
def test_sanitize_rejects(text):
    assert sanitize_llm_questions([llm_question(text)]) == []


def test_sanitize_options_and_clamp():
    clean = sanitize_llm_questions([llm_question()])
    assert [o.risk_delta for o in clean[0].options] == [-40, 60]
    assert clean[0].options[0].sets == ["verified_legit"]
    bad = llm_question()
    bad["options"][0]["label"] = "Gửi mã OTP"
    assert sanitize_llm_questions([bad]) == []
    assert sanitize_llm_questions(None) == []


@pytest.mark.parametrize("text,expected", [
    ("Công an yêu cầu giữ bí mật", "authority_secret"),
    ("Gửi mã OTP giúp tôi", "otp_initiated"),
    ("Bạn trúng thưởng Shopee, đóng phí nhận quà", "prize_participated"),
    ("Tuyển dụng làm nhiệm vụ nhận hoa hồng", "job_deposit"),
    ("Tôi chuyển nhầm 5 triệu", "transfer_received"),
    ("Shipper giao đơn hàng AB1234", "order_expected"),
    ("Người thân bị bắt cóc gặp nạn", "relative_reached"),
    ("Chuyển giúp mình 2 triệu nhé", "urgency"),
])
def test_relevant_groups(req, text, expected):
    entities = extract_entities(text, normalize_text(text))
    signals = score_risk(req, text, {"results": []}, {"score": None}, [])["signals"]
    questions = generate_questions(req, normalize_text(text), entities, signals, "YELLOW", None, set())
    assert expected in {q.id for q in questions}


def test_entities():
    text = "Nhận [MONEY] vào STK 0123456789 TRAN VAN B, mã đơn AB1234, công ty ABC"
    entities = extract_entities(text, normalize_text(text))
    assert entities["money"] == "[MONEY]"
    assert entities["account_number"] == "0123456789"
    assert entities["account_holder"] == "TRAN VAN B"
    assert entities["order_code"] == "AB1234"
    assert entities["company"] == "ABC"


def test_emergency_and_hacked_together():
    result = apply_answers({"score": 10, "level": "GREEN", "reasons": [], "advice": []},
                           [Answer(question_id="x", option_id="yes", risk_delta=-40,
                                   sets=["money_sent", "hacked_contact"])], False)
    assert result["level"] == "RED" and result["hacked_contact_suspected"]
    assert "113" in result["advice"][0]


def test_demo_second_round(client):
    body = {"text": MONEY_TEXT, "sender": "Nam", "sender_in_contacts": True}
    first = client.post("/demo/analyze", json=body)
    assert first.status_code == 200
    question = next(q for q in first.json()["questions"] if q["id"] == "call_verify")
    option = next(o for o in question["options"] if o["id"] == "denied")
    body["answers"] = [{"question_id": question["id"], "option_id": option["id"],
                        "risk_delta": option["risk_delta"], "sets": option["sets"]}]
    second = client.post("/demo/analyze", json=body)
    assert second.status_code == 200
    assert second.json()["level"] == "RED" and second.json()["hacked_contact_suspected"]
    assert second.json()["answered"] == 1


def test_answers_limit(req, client):
    body = req.model_dump(mode="json")
    body["answers"] = [{"question_id": str(i), "option_id": "yes", "risk_delta": 0} for i in range(11)]
    with pytest.raises(ValidationError):
        AnalyzeRequest.model_validate(body)
    assert client.post("/demo/analyze", json={"text": "Xin chào", "answers": body["answers"]}).status_code == 422


def test_llm_merge_and_green(req, engine):
    payload = {"scenario_id": None, "scenario_llm_score": 70, "asks_money": False,
               "asks_otp_password": False, "impersonates_authority": False,
               "hacked_contact_suspected": False, "reasons": [], "next_steps_predicted": [],
               "questions": [llm_question(), llm_question()]}
    engine.provider.analyze = AsyncMock(return_value=payload)
    result = asyncio.run(engine.analyze(req))
    assert len([q for q in result.questions if q.id == "llm_verify"]) == 1
    payload["scenario_llm_score"] = 0
    assert asyncio.run(engine.analyze(req)).questions == []


def test_no_question_answer_logs(req, engine, caplog):
    import logging
    req.text_masked = "Gửi mã OTP cho tôi"
    req.answers = [Answer(question_id="PRIVATE_QUESTION", option_id="PRIVATE_OPTION", risk_delta=0)]
    with caplog.at_level(logging.INFO):
        asyncio.run(engine.analyze(req))
    assert "PRIVATE_QUESTION" not in caplog.text and "PRIVATE_OPTION" not in caplog.text
