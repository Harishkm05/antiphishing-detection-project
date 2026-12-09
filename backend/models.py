from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.types import TypeDecorator
from database import Base
import datetime


class UTCDateTime(TypeDecorator):
    """Stores timestamps consistently as naive UTC in SQLite and restores UTC tzinfo on read."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc)


# Database model for a Report
class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    content = Column(String, index=True)
    type = Column(String, default="url")  # url, email, sms
    reporter_info = Column(String, default="Anonymous")
    status = Column(String, default="pending")  # pending or resolved
    timestamp = Column(
        UTCDateTime(),
        default=lambda: datetime.datetime.now(datetime.timezone.utc),
        nullable=False,
    )
    
    # Pre-navigation Cyber Crime Report fields
    name = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    email = Column(String, nullable=True)
    reason = Column(String, nullable=True)
    description = Column(String, nullable=True)

# Database model for an Admin Account
class Admin(Base):
    __tablename__ = "admins"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)

# Database model for an Admin Account (PIN Based)
class PinAdmin(Base):
    __tablename__ = "pin_admins"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    pin_hash = Column(String)
