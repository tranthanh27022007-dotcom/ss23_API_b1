from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, status
from jose import jwt

from ss23_API.b1.config import SECRET_KEY, ALGORITHM
from ss23_API.b1.users import USERS
from auth import get_current_user


app = FastAPI()


@app.get("/issue-token/{username}")
def issue_token(
    username: str,
    expired: bool = False,
):
    # Kiểm tra user tồn tại
    if username not in USERS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Tạo thời gian hết hạn
    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=-5 if expired else 30
    )

    # Tạo JWT
    token = jwt.encode(
        {
            "sub": username,
            "exp": expires_at,
        },
        SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }


@app.get("/users/me")
def read_current_user(
    current_user: dict = Depends(get_current_user),
):
    return current_user