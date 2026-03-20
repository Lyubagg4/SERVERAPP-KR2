from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import Optional
import re


class UserCreate(BaseModel):
    name: str
    email: EmailStr
    age: Optional[int] = None
    is_subscribed: Optional[bool] = False

    @field_validator("age")
    @classmethod
    def validate_age(cls, value):
        if value is not None and value <= 0:
            raise ValueError("Возраст должен быть положительным числом")
        return value


class LoginData(BaseModel):
    username: str
    password: str


class CommonHeaders(BaseModel):
    user_agent: str = Field(..., alias="User-Agent")
    accept_language: str = Field(..., alias="Accept-Language")

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, value):
        pattern = r"^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:,\s*[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:;q=\d\.\d+)?) *$|^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:,\s*[a-zA-Z]{2,3}(?:-[a-zA-Z]{2})?(?:;q=\d\.\d+)?)*$"
        if not re.match(pattern, value):
            raise ValueError("Неверный формат Accept-Language")
        return value