"""Layer 3: inferensi FastAPI + Random Forest + penjelasan lokal (XAI)."""
import time, joblib
from fastapi import FastAPI
from pydantic import BaseModel, Field
from nusamart.common import FEATURES
bundle = joblib.load("artifacts/model.joblib")
model, base = bundle["model"], bundle["benign_median"]
model.n_jobs = 1
app = FastAPI(title="NusaMart AI Inference")

class Window(BaseModel):
    values: list[float] = Field(min_length=len(FEATURES), max_length=len(FEATURES))

@app.post("/predict")
def predict(w: Window):
    t = time.perf_counter()
    # Baris 0 = data asli; baris i = fitur ke-i diganti median benign (ablasi).
    rows = [w.values] + [w.values[:i] + [base[i]] + w.values[i+1:] for i in range(len(FEATURES))]
    proba = model.predict_proba(rows)
    k = int(proba[0].argmax()); label = str(model.classes_[k])
    contrib = sorted(((f, round(float(proba[0][k] - proba[i+1][k]), 4), w.values[i])
                      for i, f in enumerate(FEATURES)), key=lambda x: -x[1])
    benign = list(model.classes_).index("benign")
    return {"label": label, "threat_score": round(float(1 - proba[0][benign]), 4),
            "explanation": [{"feature": f, "contribution": c, "value": v} for f, c, v in contrib[:3]],
            "inference_ms": round((time.perf_counter() - t) * 1000, 3)}
