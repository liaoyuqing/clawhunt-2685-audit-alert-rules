"""Initial schema of the audit anomaly alert engine.

Three tables: the audit stream mirror, the raised alerts and the audit
trail of auditor notifications.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = '0001_initial'
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'audit_event',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('org_id', sa.String(length=64), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('actor_id', sa.String(length=64), nullable=False),
        sa.Column('actor_role', sa.String(length=64), nullable=False),
        sa.Column('action', sa.String(length=128), nullable=False),
        sa.Column('target_type', sa.String(length=64), nullable=False),
        sa.Column('target_id', sa.String(length=64), nullable=False),
        sa.Column('ip_digest', sa.String(length=128), nullable=False),
        sa.Column('user_agent', sa.String(length=256), nullable=False),
        sa.Column('occurred_at', sa.DateTime(), nullable=False),
        sa.Column('amount_cents', sa.BigInteger(), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('deleted_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_audit_event_org_id', 'audit_event', ['org_id'])
    op.create_index('ix_audit_event_site_id', 'audit_event', ['site_id'])
    op.create_index('ix_audit_event_actor_id', 'audit_event', ['actor_id'])
    op.create_index('ix_audit_event_action', 'audit_event', ['action'])
    op.create_index('ix_audit_event_ip_digest', 'audit_event', ['ip_digest'])
    op.create_index('ix_audit_event_occurred_at', 'audit_event', ['occurred_at'])

    op.create_table(
        'security_alert',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('org_id', sa.String(length=64), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('rule_id', sa.String(length=64), nullable=False),
        sa.Column('rule_name', sa.String(length=256), nullable=False),
        sa.Column('rule_type', sa.String(length=64), nullable=False),
        sa.Column('subject_user_id', sa.String(length=64), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('title', sa.String(length=256), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('hit_count', sa.Integer(), nullable=False),
        sa.Column('suppressed_hit_count', sa.Integer(), nullable=False),
        sa.Column('first_hit_at', sa.DateTime(), nullable=False),
        sa.Column('last_hit_at', sa.DateTime(), nullable=False),
        sa.Column('notified_at', sa.DateTime(), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('deleted_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_security_alert_org_id', 'security_alert', ['org_id'])
    op.create_index('ix_security_alert_site_id', 'security_alert', ['site_id'])
    op.create_index('ix_security_alert_rule_id', 'security_alert', ['rule_id'])
    op.create_index('ix_security_alert_subject_user_id', 'security_alert', ['subject_user_id'])
    op.create_index('ix_security_alert_first_hit_at', 'security_alert', ['first_hit_at'])
    op.create_index('ix_security_alert_last_hit_at', 'security_alert', ['last_hit_at'])

    op.create_table(
        'alert_notification',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('org_id', sa.String(length=64), nullable=False),
        sa.Column('site_id', sa.String(length=64), nullable=False),
        sa.Column('alert_id', sa.Uuid(), nullable=False),
        sa.Column('channel', sa.String(length=32), nullable=False),
        sa.Column('recipient', sa.String(length=128), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('detail', sa.Text(), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String(length=64), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
        sa.Column('deleted_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_alert_notification_org_id', 'alert_notification', ['org_id'])
    op.create_index('ix_alert_notification_site_id', 'alert_notification', ['site_id'])
    op.create_index('ix_alert_notification_alert_id', 'alert_notification', ['alert_id'])


def downgrade() -> None:
    op.drop_index('ix_alert_notification_alert_id', table_name='alert_notification')
    op.drop_index('ix_alert_notification_site_id', table_name='alert_notification')
    op.drop_index('ix_alert_notification_org_id', table_name='alert_notification')
    op.drop_table('alert_notification')
    op.drop_index('ix_security_alert_last_hit_at', table_name='security_alert')
    op.drop_index('ix_security_alert_first_hit_at', table_name='security_alert')
    op.drop_index('ix_security_alert_subject_user_id', table_name='security_alert')
    op.drop_index('ix_security_alert_rule_id', table_name='security_alert')
    op.drop_index('ix_security_alert_site_id', table_name='security_alert')
    op.drop_index('ix_security_alert_org_id', table_name='security_alert')
    op.drop_table('security_alert')
    op.drop_index('ix_audit_event_occurred_at', table_name='audit_event')
    op.drop_index('ix_audit_event_ip_digest', table_name='audit_event')
    op.drop_index('ix_audit_event_action', table_name='audit_event')
    op.drop_index('ix_audit_event_actor_id', table_name='audit_event')
    op.drop_index('ix_audit_event_site_id', table_name='audit_event')
    op.drop_index('ix_audit_event_org_id', table_name='audit_event')
    op.drop_table('audit_event')
