import io
import json
import os
import random
from datetime import datetime, timedelta, timezone

import fastavro
from azure.storage.blob import BlobServiceClient

CONN_STR = os.environ["AZURE_STORAGE_CONNECTION_STRING"]
SUB_ID = os.environ.get("AZURE_SUB_ID", "17654be6-a05c-4586-a5d9-e86cee340a80")
RG = os.environ.get("AZURE_RG", "ActivityLog_Test_RG")
NSG_NAME = os.environ.get("AZURE_NSG_NAME", "lab-nsg-01")
VNET_NAME = os.environ.get("AZURE_VNET_NAME", "lab-vnet-01")
LOG_COUNT = int(os.environ.get("LOG_COUNT", "15"))

now = datetime.now(timezone.utc)
date_path = now.strftime("%Y/%m/%d")
ts_tag = now.strftime("%H%M%S")

blob_service = BlobServiceClient.from_connection_string(CONN_STR)


def ensure_and_upload(container_name: str, blob_name: str, data: bytes) -> None:
    container = blob_service.get_container_client(container_name)
    try:
        container.create_container()
    except Exception:
        pass
    container.upload_blob(name=blob_name, data=data, overwrite=True)
    print(f"Uploaded ({LOG_COUNT} logs) -> {container_name}/{blob_name} ({len(data)} bytes)")


def build_generic_events(prefix: str) -> list[dict]:
    actions = [
        ("INFO", "auth-api", "login_success"),
        ("WARN", "auth-api", "failed_login"),
        ("INFO", "keyvault", "secret_read"),
        ("HIGH", "firewall", "blocked_outbound"),
        ("INFO", "storage", "blob_uploaded"),
    ]
    users = ["alice", "bob", "charlie", "svc-connector", "admin"]
    events = []
    for i in range(LOG_COUNT):
        t = (now - timedelta(seconds=(LOG_COUNT - i) * 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        level, service, action = random.choice(actions)
        events.append({
            "timestamp": t,
            "event_id": f"{prefix}-{ts_tag}-{i+1:02d}",
            "level": level,
            "service": service,
            "src_ip": f"10.0.1.{random.randint(10, 200)}",
            "user": random.choice(users),
            "action": action,
        })
    return events


# 1. Generic Logs (15 NDJSON lines)
generic_events = build_generic_events("gen")
ensure_and_upload(
    "generic-logs",
    f"{date_path}/generic_logs_{ts_tag}.json",
    ("\n".join(json.dumps(e) for e in generic_events) + "\n").encode("utf-8"),
)


# 2. NSG Flow Logs (Version 2 PT1H.json with 15 flowTuples)
base_epoch = int(now.timestamp()) - (LOG_COUNT * 5)
ports = [22, 80, 443, 3389, 8080]
nsg_tuples = []
for i in range(LOG_COUNT):
    ep = base_epoch + (i * 5)
    packets = random.randint(4, 40)
    bytes_sent = packets * random.randint(64, 512)
    nsg_tuples.append(
        f"{ep},10.0.0.{random.randint(4, 50)},52.239.{random.randint(1, 250)}.{random.randint(1, 250)},"
        f"{random.randint(40000, 65000)},{random.choice(ports)},T,{random.choice(['I', 'O'])},"
        f"{random.choice(['A', 'A', 'A', 'D'])},E,{packets},{bytes_sent},{packets},{bytes_sent}"
    )

nsg_resource_id = (
    f"/SUBSCRIPTIONS/{SUB_ID}/RESOURCEGROUPS/{RG}"
    f"/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/{NSG_NAME}"
)
nsg_payload = {
    "records": [{
        "time": now.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "systemId": "00000000-0000-0000-0000-000000000000",
        "macAddress": "000D3A112233",
        "category": "NetworkSecurityGroupFlowEvent",
        "resourceId": nsg_resource_id,
        "operationName": "NetworkSecurityGroupFlowEvents",
        "properties": {
            "Version": 2,
            "flows": [{
                "rule": "DefaultRule_AllowInternetOutBound",
                "flows": [{"mac": "000D3A112233", "flowTuples": nsg_tuples}],
            }],
        },
    }]
}
nsg_blob_path = (
    f"resourceId={nsg_resource_id}"
    f"/y={now.strftime('%Y')}/m={now.strftime('%m')}/d={now.strftime('%d')}/h={now.strftime('%H')}/m=00"
    f"/macAddress=000D3A112233/PT1H.json"
)
ensure_and_upload(
    "insights-logs-networksecuritygroupflowevent",
    nsg_blob_path,
    json.dumps(nsg_payload).encode("utf-8"),
)


# 3. AVRO Logs (15 records in .avro)
avro_schema = {
    "type": "record",
    "name": "AzureLogRecord",
    "fields": [
        {"name": "timestamp", "type": "string"},
        {"name": "event_id", "type": "string"},
        {"name": "source", "type": "string"},
        {"name": "severity", "type": "string"},
        {"name": "src_ip", "type": "string"},
        {"name": "message", "type": "string"},
    ],
}
severities = ["INFO", "LOW", "MEDIUM", "HIGH"]
messages = [
    "User login succeeded",
    "Suspicious IP blocked by NSG",
    "Storage SAS token accessed",
    "Key Vault secret retrieved",
    "Multiple failed SSH attempts",
]
avro_records = [
    {
        "timestamp": (now - timedelta(seconds=(LOG_COUNT - i) * 10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event_id": f"avro-{ts_tag}-{i+1:02d}",
        "source": "azure-lab",
        "severity": random.choice(severities),
        "src_ip": f"192.168.1.{random.randint(10, 200)}",
        "message": random.choice(messages),
    }
    for i in range(LOG_COUNT)
]
avro_buf = io.BytesIO()
fastavro.writer(avro_buf, fastavro.parse_schema(avro_schema), avro_records)
ensure_and_upload(
    "avro-logs",
    f"{date_path}/avro_logs_{ts_tag}.avro",
    avro_buf.getvalue(),
)


# 4. VNET Flow Logs (Version 4 PT1H.json with 15 flowTuples)
vnet_tuples = []
for i in range(LOG_COUNT):
    ep = base_epoch + (i * 5)
    packets = random.randint(4, 40)
    bytes_sent = packets * random.randint(64, 512)
    vnet_tuples.append(
        f"{ep},10.0.0.{random.randint(4, 50)},13.107.{random.randint(1, 250)}.{random.randint(1, 250)},"
        f"{random.randint(40000, 65000)},{random.choice(ports)},6,{random.choice(['I', 'O'])},"
        f"C,NX,{packets},{bytes_sent},{packets},{bytes_sent}"
    )

vnet_flowlog_name = f"NETWORKWATCHER_EASTUS_{VNET_NAME.upper()}-FLOWLOGS"
vnet_payload = {
    "records": [{
        "time": now.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "flowLogVersion": 4,
        "flowLogGUID": "00000000-0000-0000-0000-000000000000",
        "macAddress": "000D3A112233",
        "category": "FlowLogFlowEvent",
        "flowLogResourceID": (
            f"/SUBSCRIPTIONS/{SUB_ID.upper()}/RESOURCEGROUPS/NETWORKWATCHERRG"
            f"/PROVIDERS/MICROSOFT.NETWORK/NETWORKWATCHERS/NETWORKWATCHER_EASTUS"
            f"/FLOWLOGS/{VNET_NAME.upper()}-FLOWLOGS"
        ),
        "targetResourceID": (
            f"/SUBSCRIPTIONS/{SUB_ID.upper()}/RESOURCEGROUPS/{RG.upper()}"
            f"/PROVIDERS/MICROSOFT.NETWORK/VIRTUALNETWORKS/{VNET_NAME.upper()}"
        ),
        "operationName": "FlowLogFlowEvent",
        "flowRecords": {
            "flows": [{
                "aclID": "00000000-0000-0000-0000-000000000000",
                "flowGroups": [{
                    "rule": "DefaultRule_AllowInternetOutBound",
                    "flowTuples": vnet_tuples,
                }],
            }]
        },
    }]
}
vnet_blob_path = (
    f"flowLogResourceID=/{SUB_ID.upper()}_NETWORKWATCHERRG/{vnet_flowlog_name}"
    f"/y={now.strftime('%Y')}/m={now.strftime('%m')}/d={now.strftime('%d')}/h={now.strftime('%H')}/m=00"
    f"/macAddress=000D3A112233/PT1H.json"
)
ensure_and_upload(
    "insights-logs-flowlogflowevent",
    vnet_blob_path,
    json.dumps(vnet_payload).encode("utf-8"),
)


# 5. JSON Array Logs (15 objects in a single JSON array)
json_array_events = build_generic_events("jarr")
ensure_and_upload(
    "json-array-logs",
    f"{date_path}/json_array_logs_{ts_tag}.json",
    json.dumps(json_array_events, indent=2).encode("utf-8"),
)
