from datetime import datetime, timezone

from pymongo.errors import PyMongoError

from app.auth.jwt_handler import create_access_token
from app.auth.password import hash_password, verify_password
from app.database.mongodb import DatabaseUnavailableError, get_database
from app.utils.logger import logger


class AuthService:

    @staticmethod
    def _users():
        # Resolve the collection through the same configured database used by
        # audit logging.  This also keeps database access easy to mock in tests.
        return get_database()["users"]

    @classmethod
    async def register_user(
        cls,
        name: str,
        email: str,
        password: str
    ):

        try:
            users = cls._users()
            existing_user = await users.find_one({
                "email": email
            })

            if existing_user:
                raise ValueError("User with this email already exists")

            hashed_password = hash_password(password)

            user = {
                "name": name,
                "email": email,
                "password": hashed_password,
                "role": "guest",
                "created_at": datetime.now(timezone.utc)
            }

            result = await users.insert_one(user)
        except PyMongoError as error:
            # Do not log the driver exception: it can include a connection URI.
            logger.warning("MongoDB is unavailable while registering a user")
            raise DatabaseUnavailableError("MongoDB is unavailable") from error

        return {
            "id": str(result.inserted_id),
            "name": name,
            "email": email,
            "role": "guest"
        }


    @classmethod
    async def authenticate_user(
        cls,
        email: str,
        password: str
    ):

        try:
            user = await cls._users().find_one({
                "email": email
            })
        except PyMongoError as error:
            logger.warning("MongoDB is unavailable while authenticating a user")
            raise DatabaseUnavailableError("MongoDB is unavailable") from error

        if not user:
            return None

        if not verify_password(
            password,
            user["password"]
        ):
            return None

        token = create_access_token({
            "sub": str(user["_id"]),
            "email": user["email"],
            "role": user["role"]
        })

        return token
