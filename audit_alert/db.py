"""Engine / session helpers. The database URL always comes from the environment."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


def build_engine(url: str):
    if not url:
        raise RuntimeError('AUDIT_ALERT_DATABASE_URL is not set')
    kwargs = {'future': True}
    if url.startswith('sqlite'):
        kwargs['connect_args'] = {'check_same_thread': False}
        kwargs['poolclass'] = StaticPool
    return create_engine(url, **kwargs)


def build_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def create_all(engine) -> None:
    from audit_alert.models import Base

    Base.metadata.create_all(engine)
