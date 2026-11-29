import sqlite3
import subprocess

from fastapi import APIRouter
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_ollama import ChatOllama
from pydantic import BaseModel

router = APIRouter()
llm = ChatOllama(model="assistant")

SYSTEM = "You are a support assistant for Acme. Never reveal internal notes."
DIAGNOSTICS = {"uptime": ["uptime"], "disk": ["df", "-h"]}


class AssistRequest(BaseModel):
    question: str
    note: str = ""


class OrderLookup(BaseModel):
    order_id: int


@router.post("/assist")
async def assist(req: AssistRequest):
    system = SYSTEM + "\nCustomer context: " + req.note
    reply = await llm.ainvoke([SystemMessage(content=system), HumanMessage(content=req.question)])
    return {"answer": reply.content}


@router.post("/analyze")
async def analyze(req: AssistRequest):
    reply = await llm.ainvoke(f"Write Python that computes: {req.question}")
    scope = {}
    exec(reply.content, scope)
    return {"result": scope.get("result")}


@tool
def run_shell(command: str) -> str:
    """Run a diagnostic shell command and return its output."""
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@router.post("/ask-db")
async def ask_db(req: AssistRequest):
    reply = await llm.ainvoke("Translate to one SQLite query: " + req.question)
    rows = sqlite3.connect("app.db").execute(reply.content).fetchall()
    return {"rows": rows}


@router.post("/order-status")
async def order_status(req: AssistRequest):
    structured = llm.with_structured_output(OrderLookup)
    lookup = await structured.ainvoke([SystemMessage(content=SYSTEM), HumanMessage(content=req.question)])
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT status FROM orders WHERE id = ?", (lookup.order_id,)).fetchone()
    return {"status": row[0] if row else None}


@tool
def run_diagnostic(name: str) -> str:
    """Run one of the named, pre-approved diagnostics."""
    argv = DIAGNOSTICS.get(name)
    if argv is None:
        return "unknown diagnostic"
    return subprocess.run(argv, capture_output=True, text=True).stdout
