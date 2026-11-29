from typing import Literal

import httpx
from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .deps import get_session
from .models import User

app = FastAPI()


class ReportQuery(BaseModel):
    account_id: int
    sort: Literal["created", "amount"] = "created"


class Profile(BaseModel):
    name: str
    role: str
    website: str


@app.get("/users/search")
async def search_users(q: str, session: AsyncSession = Depends(get_session)):
    result = await session.execute(text(f"SELECT id, name FROM users WHERE name LIKE '%{q}%'"))
    return [dict(r._mapping) for r in result]


@app.get("/users/by-role")
async def by_role(role: str, session: AsyncSession = Depends(get_session)):
    stmt = select(User).where(text("role = '" + role + "'"))
    rows = await session.execute(stmt)
    return [u.name for u in rows.scalars()]


@app.post("/profile")
async def update_profile(profile: Profile, session: AsyncSession = Depends(get_session)):
    name, role = profile.name, profile.role
    await session.execute(text("UPDATE users SET role = '%s' WHERE name = '%s'" % (role, name)))
    await session.commit()
    return {"ok": True}


@app.post("/profile/preview")
async def preview(profile: Profile):
    async with httpx.AsyncClient(timeout=5) as client:
        resp = await client.get(profile.website)
    return {"status": resp.status_code}


@app.get("/users/{user_id}")
async def get_user(user_id: int, session: AsyncSession = Depends(get_session)):
    result = await session.execute(text(f"SELECT id, name FROM users WHERE id = {user_id}"))
    return [dict(r._mapping) for r in result]


@app.post("/reports")
async def reports(body: ReportQuery, session: AsyncSession = Depends(get_session)):
    sql = f"SELECT * FROM invoices WHERE account_id = {body.account_id} ORDER BY {body.sort}"
    result = await session.execute(text(sql))
    return [dict(r._mapping) for r in result]


@app.get("/people/find")
async def find(name: str, session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(User).where(User.name == name))
    return [u.id for u in result.scalars()]


@app.get("/people/find2")
async def find_bound(name: str, session: AsyncSession = Depends(get_session)):
    result = await session.execute(text("SELECT id FROM users WHERE name = :name"), {"name": name})
    return [r.id for r in result]
