from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import sessionmaker

from app.database.base import Base


BASE_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = BASE_DIR / "data"

DATABASE_PATH = DATA_DIR / "netguard.db"


DATABASE_URL = URL.create(
    drivername="sqlite",
    database=str(DATABASE_PATH),
)


engine = create_engine(
    DATABASE_URL,
    connect_args={
        "check_same_thread": False
    },
    echo=False,
)


SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
)


def init_db():

    from app.models import asset
    from app.models import security_event
    from app.models import traffic_flow

    DATA_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    Base.metadata.create_all(
        bind=engine
    )

    with engine.connect() as connection:

        connection.execute(
            text("SELECT 1")
        )


def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()


def check_database():

    with engine.connect() as connection:

        result = connection.execute(
            text("SELECT 1")
        ).scalar_one()

        return result == 1