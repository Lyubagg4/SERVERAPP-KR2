from fastapi import FastAPI, Response, Request, HTTPException, Header
from fastapi.responses import JSONResponse
from models import UserCreate, LoginData
from typing import Optional
from uuid import uuid4
from itsdangerous import Signer, BadSignature
import time
from datetime import datetime

app = FastAPI()

SECRET_KEY = "super_secret_key_for_kr2"
signer = Signer(SECRET_KEY)

# -----------------------------
# Данные для задания 3.2
# -----------------------------
sample_products = [
    {
        "product_id": 123,
        "name": "Smartphone",
        "category": "Electronics",
        "price": 599.99
    },
    {
        "product_id": 456,
        "name": "Phone Case",
        "category": "Accessories",
        "price": 19.99
    },
    {
        "product_id": 789,
        "name": "Iphone",
        "category": "Electronics",
        "price": 1299.99
    },
    {
        "product_id": 101,
        "name": "Headphones",
        "category": "Accessories",
        "price": 99.99
    },
    {
        "product_id": 202,
        "name": "Smartwatch",
        "category": "Electronics",
        "price": 299.99
    }
]

# Простая "база" пользователей
valid_users = {
    "user123": "password123"
}


# =========================================================
# ЗАДАНИЕ 3.1
# =========================================================
@app.post("/create_user")
def create_user(user: UserCreate):
    return user


# =========================================================
# ЗАДАНИЕ 3.2
# Важно: search объявлен раньше, чем /product/{product_id}
# =========================================================
@app.get("/products/search")
def search_products(keyword: str, category: Optional[str] = None, limit: int = 10):
    results = []

    for product in sample_products:
        keyword_match = keyword.lower() in product["name"].lower()

        category_match = True
        if category:
            category_match = product["category"].lower() == category.lower()

        if keyword_match and category_match:
            results.append(product)

    return results[:limit]


@app.get("/product/{product_id}")
def get_product(product_id: int):
    for product in sample_products:
        if product["product_id"] == product_id:
            return product
    raise HTTPException(status_code=404, detail="Product not found")


# =========================================================
# ЗАДАНИЕ 5.1 / 5.2
# Простая cookie-аутентификация + подпись
# =========================================================
@app.post("/login")
def login(data: LoginData, response: Response):
    if data.username not in valid_users or valid_users[data.username] != data.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    user_id = str(uuid4())
    signed_token = signer.sign(user_id).decode()

    response.set_cookie(
        key="session_token",
        value=signed_token,
        httponly=True,
        max_age=300,
        secure=False
    )

    return {"message": "Logged in successfully", "session_token": signed_token}


@app.get("/user")
def get_user(session_token: Optional[str] = None, request: Request = None):
    if not request:
        raise HTTPException(status_code=401, detail="Unauthorized")

    session_token = request.cookies.get("session_token")
    if not session_token:
        raise HTTPException(status_code=401, detail="Unauthorized")

    try:
        user_id = signer.unsign(session_token).decode()
    except BadSignature:
        raise HTTPException(status_code=401, detail="Unauthorized")

    return {
        "user_id": user_id,
        "message": "Authorized user"
    }


@app.get("/profile")
def profile(request: Request):
    session_token = request.cookies.get("session_token")
    if not session_token:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})

    try:
        user_id = signer.unsign(session_token).decode()
    except BadSignature:
        return JSONResponse(status_code=401, content={"message": "Unauthorized"})

    return {
        "user_id": user_id,
        "message": "Профиль пользователя"
    }


# =========================================================
# ЗАДАНИЕ 5.3
# Динамическая сессия:
# <user_id>.<timestamp> + подпись
# =========================================================
def create_session_token(user_id: str, ts: int) -> str:
    raw_value = f"{user_id}.{ts}"
    return signer.sign(raw_value).decode()


def verify_session_token(token: str):
    try:
        unsigned = signer.unsign(token).decode()
    except BadSignature:
        return None, None, "invalid"

    parts = unsigned.split(".")
    if len(parts) < 2:
        return None, None, "invalid"

    user_id = ".".join(parts[:-1])
    timestamp_str = parts[-1]

    try:
        last_activity = int(timestamp_str)
    except ValueError:
        return None, None, "invalid"

    return user_id, last_activity, None


@app.post("/login_dynamic")
def login_dynamic(data: LoginData, response: Response):
    if data.username not in valid_users or valid_users[data.username] != data.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    user_id = str(uuid4())
    now_ts = int(time.time())
    token = create_session_token(user_id, now_ts)

    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        secure=False,
        max_age=300
    )

    return {"message": "Logged in successfully", "session_token": token}


@app.get("/profile_dynamic")
def profile_dynamic(request: Request, response: Response):
    token = request.cookies.get("session_token")
    if not token:
        return JSONResponse(status_code=401, content={"message": "Session expired"})

    user_id, last_activity, error = verify_session_token(token)

    if error == "invalid":
        return JSONResponse(status_code=401, content={"message": "Invalid session"})

    now_ts = int(time.time())
    diff = now_ts - last_activity

    if diff > 300:
        return JSONResponse(status_code=401, content={"message": "Session expired"})

    if 180 <= diff <= 300:
        new_token = create_session_token(user_id, now_ts)
        response.set_cookie(
            key="session_token",
            value=new_token,
            httponly=True,
            secure=False,
            max_age=300
        )

    return {
        "user_id": user_id,
        "message": "Профиль доступен"
    }


# =========================================================
# ЗАДАНИЕ 5.4
# Работа с заголовками
# =========================================================
@app.get("/headers")
def get_headers(
    user_agent: Optional[str] = Header(None),
    accept_language: Optional[str] = Header(None)
):
    if not user_agent or not accept_language:
        raise HTTPException(status_code=400, detail="Required headers are missing")

    return {
        "User-Agent": user_agent,
        "Accept-Language": accept_language
    }


# =========================================================
# ЗАДАНИЕ 5.5
# DRY-вариант с общей обработкой заголовков
# =========================================================
def validate_accept_language(value: str):
    import re
    pattern = r"^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:,\s*[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:;q=\d\.\d+)?) *$|^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:,\s*[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:;q=\d\.\d+)?)*$"
    if not re.match(pattern, value):
        raise HTTPException(status_code=400, detail="Invalid Accept-Language format")


@app.get("/headers-common")
def headers_common(
    user_agent: Optional[str] = Header(None),
    accept_language: Optional[str] = Header(None)
):
    if not user_agent or not accept_language:
        raise HTTPException(status_code=400, detail="Required headers are missing")

    validate_accept_language(accept_language)

    return {
        "User-Agent": user_agent,
        "Accept-Language": accept_language
    }


@app.get("/info")
def info(
    response: Response,
    user_agent: Optional[str] = Header(None),
    accept_language: Optional[str] = Header(None)
):
    if not user_agent or not accept_language:
        raise HTTPException(status_code=400, detail="Required headers are missing")

    validate_accept_language(accept_language)

    response.headers["X-Server-Time"] = datetime.now().isoformat()

    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": user_agent,
            "Accept-Language": accept_language
        }
    }