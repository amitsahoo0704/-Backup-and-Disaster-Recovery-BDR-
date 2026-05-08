"""Audit upload helpers for immutable storage (S3/GCS).

This module provides a best-effort uploader that will attempt to upload
`admin_audit.jsonl` to S3 or GCS. It prefers S3 when `AUDIT_UPLOAD_MODE` is
`s3` and `boto3` is available; otherwise tries GCS when `google-cloud-storage`
is available. If neither library nor configuration is present, functions will
return False and non-fatal messages.

Note: Enabling true object-lock immutability on S3 requires the bucket to be
created with Object Lock enabled. This helper attempts to set a retention
policy after upload when possible, but bucket-level configuration is still
required by AWS.
"""
from datetime import datetime, timedelta
import os
import json
import logging

AUDIT_UPLOAD_MODE = os.environ.get("AUDIT_UPLOAD_MODE", "s3").lower()
AUDIT_S3_BUCKET = os.environ.get("AUDIT_S3_BUCKET", "")
AUDIT_GCS_BUCKET = os.environ.get("AUDIT_GCS_BUCKET", "")
AUDIT_S3_RETENTION_DAYS = int(os.environ.get("AUDIT_S3_RETENTION_DAYS", "0"))

logger = logging.getLogger("bdr.audit_uploader")


def upload_audit_file(file_path: str) -> bool:
    """Upload the given audit file to configured backend.

    Returns True on success, False otherwise.
    """
    if not os.path.exists(file_path):
        logger.warning("audit file not found: %s", file_path)
        return False

    if AUDIT_UPLOAD_MODE == "s3" and AUDIT_S3_BUCKET:
        try:
            import boto3
            s3 = boto3.client("s3")
            key = f"admin_audit/{os.path.basename(file_path)}"
            with open(file_path, "rb") as f:
                s3.put_object(Bucket=AUDIT_S3_BUCKET, Key=key, Body=f, ACL="private")

            # Try to set retention if requested (best-effort; bucket must support Object Lock)
            if AUDIT_S3_RETENTION_DAYS > 0:
                try:
                    retain_until = datetime.utcnow() + timedelta(days=AUDIT_S3_RETENTION_DAYS)
                    s3.put_object_retention(Bucket=AUDIT_S3_BUCKET, Key=key, Retention={
                        "Mode": "GOVERNANCE",
                        "RetainUntilDate": retain_until
                    })
                except Exception as e:
                    logger.warning("failed to set object retention (bucket may not support object lock): %s", e)
            logger.info("uploaded audit file to s3://%s/%s", AUDIT_S3_BUCKET, key)
            return True
        except Exception as e:
            logger.exception("s3 upload failed: %s", e)

    # Try GCS as fallback
    if AUDIT_GCS_BUCKET:
        try:
            from google.cloud import storage
            client = storage.Client()
            bucket = client.bucket(AUDIT_GCS_BUCKET)
            key = f"admin_audit/{os.path.basename(file_path)}"
            blob = bucket.blob(key)
            blob.upload_from_filename(file_path)
            # Note: GCS object immutability uses retention policies set on the bucket
            logger.info("uploaded audit file to gs://%s/%s", AUDIT_GCS_BUCKET, key)
            return True
        except Exception as e:
            logger.exception("gcs upload failed: %s", e)

    logger.warning("no upload performed for audit file (missing config or deps)")
    return False
