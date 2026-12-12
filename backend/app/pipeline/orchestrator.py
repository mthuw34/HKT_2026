import asyncio
import logging
import re
import time
from app.models import AnalyzeRequest, Verdict, LLMResult
from app.security.pii import mask_pii
from app.pipeline.scenarios import ScenarioIndex
from app.pipeline.url_check import check_urls, extract_urls
from app.pipeline.reports_db import ReportsDB
from app.pipeline.llm import NullProvider, create_provider
from app.pipeline.risk import score_risk
from app.pipeline.questions import extract_entities, generate_questions, sanitize_llm_questions, apply_answers, domain_from_url
from app.text_utils import normalize_text
from app.guard.injection import wrap_untrusted_content

CALL_RELATIVE="Gọi trực tiếp cho người thân bằng số điện thoại quen thuộc, không trả lời trong khung chat"

def extract_indicators(text,req):
    items=[{"type":"url","value":u} for u in extract_urls(text)]
    if req.sender_type=="phone": items.append({"type":"phone","value":req.sender})
    for m in re.finditer(r"(?:stk|(?:so )?tai khoan(?: ngan hang)?|(?:số )?tài khoản(?: ngân hàng)?|bank account)\s*[:：]?\s*(\d(?:[ -]?\d){5,18})",text,re.I):
        items.append({"type":"account","value":re.sub(r"\D","",m[1])})
    return items

class Orchestrator:
    def __init__(self,provider=None,index=None,db=None,use_ml=True):
        self.use_ml=use_ml
        self.provider=provider if provider is not None else create_provider()
        self.index=index if index is not None else ScenarioIndex()
        self.db=db if db is not None else ReportsDB()
    async def analyze(self,req:AnalyzeRequest)->Verdict:
        started=time.perf_counter()
        text=mask_pii(req.text_masked)
        wrapped=wrap_untrusted_content(text)
        indicators=extract_indicators(text,req)
        results=await asyncio.gather(asyncio.to_thread(check_urls,text),asyncio.to_thread(self.db.lookup,indicators),asyncio.to_thread(self.index.top_k,text,3),return_exceptions=True)
        unavailable=[]
        url,reports,matches=results
        if isinstance(url,Exception): url={"results":[],"score":None,"hard_red":False,"unavailable":True}
        if url.get("unavailable"): unavailable.append("url_check")
        if isinstance(reports,Exception): reports={"score":None,"evidence":[]}; unavailable.append("reports_db")
        if isinstance(matches,Exception): matches=[]; unavailable.append("scenarios")
        llm_error=False
        try:
            llm=await asyncio.wait_for(self.provider.analyze(wrapped,[s for s,_ in matches],req.image_base64),timeout=15)
            if llm is not None: llm=LLMResult.model_validate(llm).model_dump()
        except Exception:
            llm=None; llm_error=True
        llm_configured=not isinstance(self.provider,NullProvider)
        if llm is None: unavailable.append("llm")
        if req.source=="shared_image" and llm is None: unavailable.append("image_analysis")
        from app.ml.model import get_model
        model=get_model() if self.use_ml else None
        ml=model.probability(text) if model else None
        if model is None and self.use_ml: unavailable.append("ml_model")
        risk=score_risk(req,text,url,reports,matches,llm,ml=ml,ml_threshold=model.threshold if model else 0.56,llm_failed=llm_error or (llm is None and (llm_configured or req.source=="shared_image")))
        # A deliberately unconfigured LLM (rules-only mode) is not a failed check.
        failed_checks=[u for u in unavailable if not (u=="llm" and not llm_configured and not llm_error)]
        if failed_checks and risk["level"]=="GREEN": risk.update(level="YELLOW",score=max(31,risk["score"]))
        scenario=next((s for s,_ in matches if llm and s["id"]==llm["scenario_id"]),matches[0][0] if matches else None)
        if risk["level"]=="GREEN": scenario=None
        advice=list(scenario["advice"]) if scenario else ["Không cung cấp mã OTP, mật khẩu hoặc chuyển tiền khi chưa xác minh"]
        hard_rule_fired=risk.pop("hard_rule_fired")
        signals=risk.pop("signals")
        if req.answers:
            risk["advice"]=advice
            risk=apply_answers(risk,req.answers,hard_rule_fired)
            advice=risk.pop("advice")
        if risk["level"]=="GREEN": scenario=None
        if risk["hacked_contact_suspected"]: advice.insert(0,CALL_RELATIVE)
        # Emergency guidance must remain first even when a contact was also hacked.
        if req.answers and any("money_sent" in a.sets for a in req.answers):
            advice.sort(key=lambda a: "phong tỏa" not in a)
        normalized=normalize_text(text)
        entities=extract_entities(text,normalized)
        entities["sender"]=req.sender
        entities["domains"]=list(dict.fromkeys(domain_from_url(r["url"]) for r in url["results"] if r.get("url")))
        answered_ids={a.question_id for a in req.answers}
        questions=generate_questions(req,normalized,entities,signals,risk["level"],scenario["id"] if scenario else None,answered_ids)
        seen={q.id for q in questions} | answered_ids
        if risk["level"]!="GREEN" or any(signals.values()):
            for question in sanitize_llm_questions((llm or {}).get("questions")):
                if question.id not in seen:
                    questions.append(question)
                    seen.add(question.id)
        questions=questions[:3]
        reasons=list(risk["reasons"])
        if "image_analysis" in unavailable:
            image_reason="Chưa phân tích được nội dung ảnh; cần xác minh thêm"
            reasons=([image_reason,*reasons[:1],reasons[-1]] if req.answers else [image_reason,*reasons])
        evidence=list(reports["evidence"])
        for item in url["results"]:
            if item.get("reasons_vi"):
                evidence.append({"type":"url","value":item["url"],"finding":"; ".join(item["reasons_vi"][:3])})
        verdict=Verdict(event_id=req.event_id,**{**risk,"reasons":reasons[:3]},questions=questions,answered=len(answered_ids),scenario_id=scenario["id"] if scenario else None,scenario_vi=scenario["name_vi"] if scenario else None,advice=advice[:3],next_steps_predicted=((llm or {}).get("next_steps_predicted") or (scenario["next_steps"] if scenario else []))[:2],sources=[{"title":s["title"],"url":s["url"]} for s in (scenario["sources"] if scenario else [])],evidence=evidence,unavailable_checks=unavailable,analyzed_by="rules"+("+ml" if ml is not None else "")+("+llm" if llm else ""))
        logging.getLogger(__name__).info("event_id=%s level=%s scenario_id=%s duration_ms=%.1f",req.event_id,verdict.level,verdict.scenario_id,(time.perf_counter()-started)*1000)
        return verdict

async def analyze(req:AnalyzeRequest)->Verdict:
    return await Orchestrator().analyze(req)
