#!/usr/bin/env python3
"""
Control   : Amazon Inspector2 is Enabled with No Active Findings
Service   : Amazon Inspector2
Scope     : Regional (checked across all opted-in regions)

Notes:
  - Inspector2 is a regional service. Two things must both be true for
    a region to be COMPLIANT:
      1) Inspector2 is ENABLED for the account in that region
         (checked via batch_get_account_status()).
      2) There are zero ACTIVE findings (checked via list_findings()
         filtered on findingStatus = ACTIVE).
  - If Inspector2 is DISABLED / SUSPENDING / SUSPENDED in a region,
    findings cannot be meaningfully assessed -> NON_COMPLIANT directly,
    findings check is skipped (would be misleading/incomplete anyway).
  - "Active" findings = findingStatus ACTIVE (excludes CLOSED/SUPPRESSED
    findings, since those have already been remediated or accepted).
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Amazon Inspector2 is Enabled with No Active Findings"
MAX_SAMPLE_FINDING_ARNS = 5

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="control-audit"
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_client_error(e: ClientError) -> str:
    """Return a short, human-readable reason for a ClientError, used for SKIPPED evidence."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    reasons = {
        "AccessDeniedException": "Access denied - insufficient IAM permissions",
        "UnrecognizedClientException": "Invalid/expired credentials",
        "AuthFailure": "Authentication failure",
        "OptInRequired": "Region not opted-in / service not subscribed",
        "ThrottlingException": "Request throttled by AWS - retry later",
        "ValidationException": "Invalid request to Inspector2 (check parameters)",
    }
    return reasons.get(code, f"AWS error ({code})")


def get_inspector_status(client, account_id):
    """Return the overall Inspector2 enablement status for the account in this region.
    Returns one of: ENABLED, DISABLED, SUSPENDED, SUSPENDING, ENABLING, DISABLING, UNKNOWN."""
    response = client.batch_get_account_status(accountIds=[account_id])
    accounts = response.get("accounts", [])
    if not accounts:
        return "UNKNOWN"

    account_info = accounts[0]

    # Preferred: top-level account state, if present
    state = account_info.get("state", {})
    if state.get("status"):
        return state["status"]

    # Fallback: derive overall status from per-resource-type states
    resource_state = account_info.get("resourceState", {})
    statuses = [
        details.get("status", "DISABLED")
        for details in resource_state.values()
        if isinstance(details, dict)
    ]
    if "ENABLED" in statuses:
        return "ENABLED"
    if statuses:
        return statuses[0]
    return "UNKNOWN"


def get_active_finding_arns(client):
    """Return ARNs of all findings with findingStatus = ACTIVE."""
    filter_criteria = {
        "findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}]
    }
    finding_arns = []
    paginator = client.get_paginator("list_findings")
    for page in paginator.paginate(filterCriteria=filter_criteria):
        for finding in page.get("findings", []):
            finding_arns.append(finding.get("findingArn", "N/A"))
    return finding_arns


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session, regions):
    account_id = get_account_id(session)
    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        total_checked += 1
        resource_arn = f"arn:aws:inspector2:{region}:{account_id}:account-status"

        try:
            client = session.client("inspector2", region_name=region)
            status = get_inspector_status(client, account_id)
        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            evidence = classify_client_error(e) if isinstance(e, ClientError) else "Region endpoint unreachable"
            results.append({
                "Region": region,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": evidence,
            })
            continue

        if status != "ENABLED":
            non_compliant += 1
            results.append({
                "Region": region,
                "ResourceArn": resource_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": f"Inspector2 is not enabled in this region (status: {status})",
            })
            continue

        try:
            finding_arns = get_active_finding_arns(client)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": classify_client_error(e),
            })
            continue

        if not finding_arns:
            compliant += 1
            results.append({
                "Region": region,
                "ResourceArn": resource_arn,
                "Status": "COMPLIANT",
                "Evidence": "Inspector2 is enabled and there are no active findings",
            })
        else:
            non_compliant += 1
            sample = ", ".join(finding_arns[:MAX_SAMPLE_FINDING_ARNS])
            more = f" (+{len(finding_arns) - MAX_SAMPLE_FINDING_ARNS} more)" if len(finding_arns) > MAX_SAMPLE_FINDING_ARNS else ""
            results.append({
                "Region": region,
                "ResourceArn": resource_arn,
                "Status": "NON_COMPLIANT",
                "Evidence": f"Inspector2 enabled but {len(finding_arns)} active finding(s) present: {sample}{more}",
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"inspector2_enabled_no_active_findings_check_{account_id}.csv"
    fieldnames = ["Account", "Region", "ResourceArn", "Status", "Evidence"]

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})

    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)
    regions = get_regions(session)

    results, total_checked, compliant, non_compliant, skipped = check_control(session, regions)

    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(results, account_id)

    print("\n" + "=" * 60)
    print(f"CONTROL   : {CONTROL_NAME}")
    print(f"ACCOUNT   : {account_id}")
    print("=" * 60)
    print(f"Total Checked   : {total_checked}")
    print(f"Compliant       : {compliant}")
    print(f"Non-Compliant   : {non_compliant}")
    print(f"Skipped         : {skipped}")
    print(f"Overall Status  : {overall}")
    print(f"CSV Report      : {csv_file}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()