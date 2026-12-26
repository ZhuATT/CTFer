import sqlite3

from fastapi import APIRouter, HTTPException

from cairn.server.db import get_conn
from cairn.server.models import (
    Category,
    CategoryListResponse,
    CreateCategoryRequest,
    UpdateCategoryRequest,
)
from cairn.server.services import (
    category_from_row,
    get_category_or_404,
    next_category_id,
    utcnow,
)

router = APIRouter(tags=["categories"])


@router.get("/categories", response_model=CategoryListResponse)
def list_categories():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM categories ORDER BY name COLLATE NOCASE, created_at"
        ).fetchall()
        return CategoryListResponse(
            items=[category_from_row(row) for row in rows],
            total=len(rows),
        )


@router.post("/categories", response_model=Category, status_code=201)
def create_category(body: CreateCategoryRequest):
    with get_conn() as conn:
        category_id = next_category_id(conn)
        now = utcnow()
        try:
            conn.execute(
                "INSERT INTO categories (id, name, created_at) VALUES (?, ?, ?)",
                (category_id, body.name, now),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Category name already exists") from exc
        row = conn.execute("SELECT * FROM categories WHERE id = ?", (category_id,)).fetchone()
        assert row is not None
        return category_from_row(row)


@router.put("/categories/{category_id}", response_model=Category)
def update_category(category_id: str, body: UpdateCategoryRequest):
    with get_conn() as conn:
        get_category_or_404(conn, category_id)
        try:
            conn.execute("UPDATE categories SET name = ? WHERE id = ?", (body.name, category_id))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Category name already exists") from exc
        row = conn.execute("SELECT * FROM categories WHERE id = ?", (category_id,)).fetchone()
        assert row is not None
        return category_from_row(row)


@router.delete("/categories/{category_id}", status_code=204)
def delete_category(category_id: str):
    with get_conn() as conn:
        get_category_or_404(conn, category_id)
        conn.execute("UPDATE projects SET category_id = NULL WHERE category_id = ?", (category_id,))
        conn.execute("DELETE FROM categories WHERE id = ?", (category_id,))
