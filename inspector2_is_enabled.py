#!/usr/bin/env python3
"""
Control   : Amazon Inspector2 is Enabled for EC2 Instances, ECR Container
            Images, Lambda Functions, and Lambda Code Scanning
Service   : Amazon Inspector2
Scope     : Regional (checked across all opted-in regions)

Notes:
  - Inspector2 enablement is account+region scoped, not a single global flag.
  - batch_get_account_status() returns a per-resource-type "resourceState"
    block for the account in that region:
        ec2, ecrRepository (a.k.a. ECR container images), lambda, lambdaCode
  - Each resource type independently reports a status such as:
        ENABLED, DISABLED, SUSPENDED, PENDING
  - The control requires ALL FOUR scan types to be ENABLED in a region for
    that region to be COMPLIANT. If any one is missing, the region is
    NON_COMPLIANT and evidence lists exactly which scan type(s) failed.
"""

import argparse
import csv

import boto3
from botocore.exceptions import ClientError, EndpointConnectionError
from tqdm import tqdm

CONTROL_NAME = "Inspector2 Enabled for EC2, ECR, Lambda Functions, and Lambda Code"

# Map of: result key in resourceState -> human-readable label
REQUIRED_SCAN_TYPES = {
    "ec2": "EC2 Instances",
    "ecrRepository": "ECR Container Images",
    "lambda": "Lambda Functions",
    "lambdaCode": "Lambda Code Scanning",
}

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
        "ValidationException": "Invalid request to Inspector2 (check account ID / region)",
    }
    return reasons.get(code, f"AWS error ({code})")


def get_resource_state_statuses(account_status: dict) -> dict:
    """Extract {scan_type: status} for the four required scan types from a
    single account entry in batch_get_account_status()'s response."""
    resource_state = account_status.get("resourceState", {})
    statuses = {}
    for key in REQUIRED_SCAN_TYPES:
        block = resource_state.get(key, {})
        statuses[key] = block.get("status", "DISABLED")
    return statuses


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
        resource_arn = f"arn:aws:inspector2:{region}:{account_id}:status"
        try:
            client = session.client("inspector2", region_name=region)
            response = client.batch_get_account_status(accountIds=[account_id])

            accounts = response.get("accounts", [])
            failed_accounts = response.get("failedAccounts", [])

            if failed_accounts:
                skipped += 1
                reason = failed_accounts[0].get("errorMessage", "Account status could not be retrieved")
                results.append({
                    "Region": region,
                    "AccountIdChecked": account_id,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": reason,
                })
                continue

            if not accounts:
                skipped += 1
                results.append({
                    "Region": region,
                    "AccountIdChecked": account_id,
                    "ResourceArn": resource_arn,
                    "Status": "SKIPPED",
                    "Evidence": "No account status returned by Inspector2",
                })
                continue

            statuses = get_resource_state_statuses(accounts[0])
            disabled_types = [
                label for key, label in REQUIRED_SCAN_TYPES.items()
                if statuses.get(key) != "ENABLED"
            ]

            if not disabled_types:
                compliant += 1
                results.append({
                    "Region": region,
                    "AccountIdChecked": account_id,
                    "ResourceArn": resource_arn,
                    "Status": "COMPLIANT",
                    "Evidence": "All required scan types are ENABLED (EC2, ECR, Lambda, Lambda Code)",
                })
            else:
                non_compliant += 1
                detail_str = ", ".join(
                    f"{label}={statuses[key]}"
                    for key, label in REQUIRED_SCAN_TYPES.items()
                )
                results.append({
                    "Region": region,
                    "AccountIdChecked": account_id,
                    "ResourceArn": resource_arn,
                    "Status": "NON_COMPLIANT",
                    "Evidence": f"Not fully enabled - {', '.join(disabled_types)} disabled/missing. Full status: {detail_str}",
                })

        except (ClientError, EndpointConnectionError) as e:
            skipped += 1
            evidence = classify_client_error(e) if isinstance(e, ClientError) else "Region endpoint unreachable"
            results.append({
                "Region": region,
                "AccountIdChecked": account_id,
                "ResourceArn": resource_arn,
                "Status": "SKIPPED",
                "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(results, account_id):
    filename = f"inspector2_enabled_check_{account_id}.csv"
    fieldnames = ["Account", "Region", "AccountIdChecked", "ResourceArn", "Status", "Evidence"]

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