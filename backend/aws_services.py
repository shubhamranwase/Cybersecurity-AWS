import json
import os
from datetime import datetime, timedelta, timezone
import boto3


def _get_region():
    return os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"


# ── GuardDuty Findings ──────────────────────────────────────
def get_guardduty_findings():
    client = boto3.client("guardduty", region_name=_get_region())
    detectors = client.list_detectors().get("DetectorIds", [])
    if not detectors:
        return []
    detector_id = detectors[0]

    finding_ids = client.list_findings(
        DetectorId=detector_id,
        FindingCriteria={
            "Criterion": {"severity": {"Gte": 4}}
        },
    ).get("FindingIds", [])

    if not finding_ids:
        return []

    findings = client.get_findings(
        DetectorId=detector_id,
        FindingIds=finding_ids[:20],
    ).get("Findings", [])

    return [
        {
            "id": f.get("Id", ""),
            "title": f.get("Title", "Untitled Finding"),
            "severity": f.get("Severity", 0),
            "type": f.get("Type", "Unknown"),
            "region": f.get("Region", _get_region()),
            "updated_at": (
                f["UpdatedAt"].isoformat()
                if hasattr(f.get("UpdatedAt"), "isoformat")
                else f.get("UpdatedAt", "")
            ),
            "status": (
                "ARCHIVED"
                if f.get("Service", {}).get("Archived", False)
                else "ACTIVE"
            ),
        }
        for f in findings
    ]


# ── CloudTrail Events ───────────────────────────────────────
def get_cloudtrail_events():
    client = boto3.client("cloudtrail", region_name=_get_region())
    response = client.lookup_events(
        LookupAttributes=[
            {"AttributeKey": "EventName", "AttributeValue": "ConsoleLogin"}
        ],
        MaxResults=20,
    )
    events = []
    for e in response.get("Events", []):
        raw_event = e.get("CloudTrailEvent") or "{}"
        try:
            detail = json.loads(raw_event)
        except (TypeError, ValueError):
            detail = {}

        event_time = e.get("EventTime", "")
        events.append(
            {
                "event_name": e.get("EventName", "ConsoleLogin"),
                "username": e.get("Username", "Unknown"),
                "event_time": (
                    event_time.isoformat()
                    if hasattr(event_time, "isoformat")
                    else str(event_time)
                ),
                "source_ip": detail.get("sourceIPAddress", "N/A"),
            }
        )
    return events


# ── CloudWatch Logs ─────────────────────────────────────────
def get_cloudwatch_logs(log_group_name, minutes=30):
    client = boto3.client("logs", region_name=_get_region())
    now = datetime.now(timezone.utc)
    end_time = int(now.timestamp() * 1000)
    start_time = int((now - timedelta(minutes=minutes)).timestamp() * 1000)

    response = client.filter_log_events(
        logGroupName=log_group_name,
        startTime=start_time,
        endTime=end_time,
        limit=50,
    )
    return [
        {
            "timestamp": event.get("timestamp", 0),
            "message": event.get("message", ""),
            "log_stream": event.get("logStreamName", ""),
        }
        for event in response.get("events", [])
    ]


# ── Security Hub Findings ───────────────────────────────────
def get_security_hub_findings():
    client = boto3.client("securityhub", region_name=_get_region())
    response = client.get_findings(
        Filters={
            "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        },
        MaxResults=20,
    )
    results = []
    for f in response.get("Findings", []):
        description = f.get("Description", "")
        if len(description) > 140:
            description = description[:140] + "..."
        results.append(
            {
                "id": f.get("Id", ""),
                "title": f.get("Title", "Untitled Finding"),
                "severity": f.get("Severity", {}).get("Label", "LOW"),
                "product": f.get("ProductName", "Security Hub"),
                "description": description,
            }
        )
    return results


# ── SNS Alert ───────────────────────────────────────────────
def send_sns_alert(topic_arn, subject, message):
    client = boto3.client("sns", region_name=_get_region())
    response = client.publish(
        TopicArn=topic_arn,
        Subject=subject,
        Message=message,
    )
    return response["MessageId"]
