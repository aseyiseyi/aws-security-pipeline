import boto3
import json
import base64
import time
from datetime import datetime, timezone


def lambda_handler(event, context):
    iam = boto3.client('iam')
    findings = []

    # 1. Check for users with AdministratorAccess
    admin_policy = 'arn:aws:iam::aws:policy/AdministratorAccess'
    admin_entities = iam.list_entities_for_policy(PolicyArn=admin_policy)

    for user in admin_entities['PolicyUsers']:
        findings.append({
            'severity': 'HIGH',
            'check': 'AdministratorAccess',
            'resource': user['UserName'],
            'detail': f"User {user['UserName']} has AdministratorAccess"
        })

    # 2. Generate and wait for credential report
    iam.generate_credential_report()
    report = None
    for i in range(10):
        try:
            report = iam.get_credential_report()
            break
        except Exception as e:
            if 'ReportInProgress' in str(e) or 'NotReady' in str(e):
                print(f"Waiting for report... ({i+1}/10)")
                time.sleep(3)
            else:
                raise e

    if report is None:
        print("Could not generate credential report")
    else:
        raw = report['Content']
        if isinstance(raw, bytes):
            content = raw.decode('utf-8')
        else:
            content = str(raw)

        lines = content.strip().split('\n')
        headers = lines[0].strip().split(',')

        for line in lines[1:]:
            line = line.strip()
            if not line:
                continue
            values = line.split(',')
            row = dict(zip(headers, values))
            username = row.get('user', '')

            if username == '<root_account>':
                continue

            if row.get('mfa_active', '').strip() == 'false':
                findings.append({
                    'severity': 'CRITICAL',
                    'check': 'MFA_disabled',
                    'resource': username,
                    'detail': f"User {username} does not have MFA enabled"
                })

            last_changed = row.get('password_last_changed', 'N/A').strip()
            if last_changed not in ['N/A', 'not_supported', 'no_information']:
                try:
                    changed_date = datetime.fromisoformat(
                        last_changed.replace('Z', '+00:00')
                    )
                    age_days = (datetime.now(timezone.utc) - changed_date).days
                    if age_days > 90:
                        findings.append({
                            'severity': 'MEDIUM',
                            'check': 'password_age',
                            'resource': username,
                            'detail': f"Password for {username} is {age_days} days old"
                        })
                except Exception:
                    pass

    # 3. Check for stale access keys
    users = iam.list_users()
    for user in users['Users']:
        username = user['UserName']
        keys = iam.list_access_keys(UserName=username)
        for key in keys['AccessKeyMetadata']:
            if key['Status'] == 'Active':
                last_used_info = iam.get_access_key_last_used(
                    AccessKeyId=key['AccessKeyId']
                )
                last_used = last_used_info['AccessKeyLastUsed'].get('LastUsedDate')
                if last_used:
                    age_days = (datetime.now(timezone.utc) - last_used).days
                    if age_days > 90:
                        findings.append({
                            'severity': 'HIGH',
                            'check': 'stale_access_key',
                            'resource': username,
                            'detail': f"Access key unused for {age_days} days"
                        })

    # 4. Build report
    report_data = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'total_findings': len(findings),
        'critical': len([f for f in findings if f['severity'] == 'CRITICAL']),
        'high': len([f for f in findings if f['severity'] == 'HIGH']),
        'medium': len([f for f in findings if f['severity'] == 'MEDIUM']),
        'findings': findings
    }

    print(json.dumps(report_data, indent=2))
    return report_data