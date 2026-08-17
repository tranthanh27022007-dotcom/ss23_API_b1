from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt, JWTError, ExpiredSignatureError

from ss23_API.b1.config import SECRET_KEY, ALGORITHM
from ss23_API.b1.users import USERS


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


def get_current_user(
    token: str = Depends(oauth2_scheme),
):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid token",
        headers={
            "WWW-Authenticate": "Bearer"
        },
    )

    try:
        # 1. Kiểm tra chữ ký
        # 2. Kiểm tra thời hạn exp
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        # 3. Kiểm tra sub
        username = payload.get("sub")

        if not username:
            raise credentials_exception

    except ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    except JWTError:
        raise credentials_exception

    # 4. Kiểm tra tài khoản có tồn tại
    user = USERS.get(username)

    if user is None:
        raise credentials_exception

    # 5. Kiểm tra tài khoản có đang hoạt động
    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is inactive",
        )

    return user