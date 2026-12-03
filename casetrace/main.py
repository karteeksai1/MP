import os
from typing import Literal
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from . import assessment, store, models
from .events import parse_events, parse_raw_log, parse_cic_flow_csv
from .investigation import investigate
from .llm import explain
from . import simulation
import csv
import io

load_dotenv()
app = FastAPI(title="CaseTrace")
app.mount("/static", StaticFiles(directory="casetrace/static"), name="static")


@app.get("/")
def home():
    return FileResponse("casetrace/static/landing.html")


@app.get("/app")
def workspace():
    return FileResponse("casetrace/static/index.html")


@app.get("/api/health")
def health():
    return {"status": "ready", "llm": os.getenv("CASETRACE_LLM", "rules"),
            "storage": "Neon / PostgreSQL" if os.getenv("DATABASE_URL", "").strip() else "Local SQLite"}


@app.get("/api/records")
def records():
    return store.records()


class DemoRequest(BaseModel):
    path: Literal["/demo/before", "/demo/after"]


@app.post("/api/assess/demo")
def demo_scan(body: DemoRequest):
    snapshot = assessment.Snapshot(url="http://127.0.0.1:8000" + body.path, status=200,
                                   headers=assessment.demo_headers(body.path.endswith("after")))
    result = assessment.assess(snapshot, demo=True)
    result["source"] = "Built-in demonstration response fixture"
    return store.save("assessment", result)


@app.post("/api/assess/import")
def import_scan(body: assessment.Snapshot):
    return store.save("assessment", assessment.assess(body))


class LogsRequest(BaseModel):
    content: str = Field(max_length=1000000)
    format: Literal["json", "csv", "apache", "syslog", "cic"] = "json"


@app.post("/api/investigate")
def investigation(body: LogsRequest):
    try:
        if body.format in {"apache", "syslog"}:
            events = parse_raw_log(body.content, body.format)
        elif body.format == "cic":
            events = parse_cic_flow_csv(body.content, "CICFlowMeter upload")
        else:
            events = parse_events(body.content, body.format)
    except (ValueError, TypeError) as error:
        raise HTTPException(422, "Invalid log data. Check the documented schema and timezone.") from error
    return store.save("investigation", investigate(events))


@app.post("/api/records/{record_id}/explain")
def explanation(record_id: str):
    record = store.get(record_id)
    if not record or record["kind"] != "investigation":
        raise HTTPException(404, "Investigation not found.")
    return store.save("explanation", {"investigation_id": record_id, **explain(record["payload"]["events"])})


@app.get("/api/models")
def model_metrics():
    return models.evaluate()


class DatasetEvaluationRequest(BaseModel):
    content: str = Field(min_length=1, max_length=1000000)
    dataset_name: str = Field(min_length=1, max_length=120)
    label_column: str = Field(default="label", min_length=1, max_length=100)


@app.post("/api/models/evaluate-dataset")
def evaluate_dataset(body: DatasetEvaluationRequest):
    try:
        rows = list(csv.DictReader(io.StringIO(body.content)))
        result = models.evaluate_labeled_rows(rows, body.dataset_name, body.label_column)
        return store.save("model_evaluation", result)
    except (ValueError, TypeError) as error:
        raise HTTPException(422, str(error)) from error


@app.get("/api/simulations/{scenario_id}")
def get_simulation(scenario_id: str):
    try:
        fixture = simulation.scenario(scenario_id)
        return store.save("simulation", fixture)
    except ValueError as error:
        raise HTTPException(404, "Unknown scenario.") from error


@app.get("/api/simulations/{scenario_id}/evaluate")
def score_simulation(scenario_id: str):
    try:
        return store.save("simulation_evaluation", simulation.evaluate_scenario(scenario_id))
    except ValueError as error:
        raise HTTPException(404, "Unknown scenario.") from error


@app.post("/api/simulations/{scenario_id}/investigate")
def investigate_simulation(scenario_id: str):
    try:
        fixture = simulation.scenario(scenario_id)
        return store.save("investigation", investigate(fixture["events"]))
    except ValueError as error:
        raise HTTPException(404, "Unknown scenario.") from error


@app.get("/demo/{version}")
def demo(version: Literal["before", "after"]):
    return HTMLResponse("<h1>Demo portal</h1><p>Inspect this page's response headers.</p>",
                        headers=dict(assessment.demo_headers(version == "after")))


class WebsiteRequest(BaseModel):
    url: str = Field(max_length=500)
    authorized: Literal[True]


@app.post("/api/assess/website")
def website_scan(body: WebsiteRequest):
    from .website import inspect
    try:
        result = assessment.assess(inspect(body.url))
        result["source"] = "Live passive HTTP response inspection"
        return store.save("assessment", result)
    except Exception as error:
        raise HTTPException(422, "Could not inspect this URL. Check HTTPS, public accessibility, and response headers.") from error


@app.get("/api/websites")
def websites():
    return [dict(id=site["id"], origin=site["origin"], latest=site["latest"],
                 assessment_count=len(site["assessments"])) for site in store.website_history()]


@app.get("/api/websites/{website_id}")
def website_findings(website_id: str):
    site = next((site for site in store.website_history() if site["id"] == website_id), None)
    if site is None:
        raise HTTPException(404, "Website not found.")
    site["suggestions"] = store.suggestions(site["latest"]["payload"])
    return site
