import logging
import math
import re
from collections import Counter
from pathlib import Path
import yaml
from pydantic import BaseModel
from app.config import ROOT
from app.text_utils import normalize_text

class ScenarioSource(BaseModel):
    title: str
    url: str
    date: str
class Scenario(BaseModel):
    id: str
    name_vi: str
    targets: list[str]
    steps: list[str]
    typical_phrases: list[str]
    keywords: list[str]
    red_flags: list[str]
    next_steps: list[str]
    advice: list[str]
    sources: list[ScenarioSource]
def tokenize(text):
    return re.findall(r"[a-z0-9]+", normalize_text(text))
class ScenarioIndex:
    def __init__(self, directory=ROOT / "data/scenarios"):
        self.scenarios = []
        for path in sorted(Path(directory).glob("*.yaml")):
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for source in raw.get("sources", []):
                        source["date"] = str(source.get("date", ""))
                self.scenarios.append(Scenario.model_validate(raw).model_dump())
            except Exception:
                logging.getLogger(__name__).warning("Skipped invalid scenario file")
        self.docs = [Counter(tokenize(" ".join([s["name_vi"], *s["keywords"], *s["typical_phrases"], *s["red_flags"]]))) for s in self.scenarios]
        self.average = sum(sum(d.values()) for d in self.docs) / max(1,len(self.docs))
        self.df = Counter(word for doc in self.docs for word in doc)
    def top_k(self, text, k=3):
        query = set(tokenize(text)); scores = []
        for scenario, doc in zip(self.scenarios, self.docs):
            score = 0.0
            for word in query & doc.keys():
                idf = math.log(1 + (len(self.docs)-self.df[word]+.5)/(self.df[word]+.5))
                tf = doc[word]
                score += idf*tf*2.5/(tf+1.5*(.25+.75*sum(doc.values())/max(1,self.average)))
            if score > 0:
                scores.append((scenario,score))
        return sorted(scores,key=lambda pair:pair[1],reverse=True)[:max(0,k)]
def top_k(text,k=3):
    return ScenarioIndex().top_k(text,k)
