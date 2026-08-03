import boto3
from datetime import datetime, timezone

STALE_THRESHOLD_DAYS = 90

def check_stale_access_keys():
    iam = boto3.client('iam')
    findings = []
    now = datetime.now(timezone.utc)

    paginator = iam.get_paginator('list_users')
    for page in paginator.paginate():
        for user in page['Users']:
            username = user['UserName']
            keys = iam.list_access_keys(UserName=username)['AccessKeyMetadata']

            for key in keys:
                key_id = key['AccessKeyId']
                created = key['CreateDate']
                age_days = (now - created).days

                last_used_resp = iam.get_access_key_last_used(AccessKeyId=key_id)
                last_used_info = last_used_resp.get('AccessKeyLastUsed', {})
                last_used_date = last_used_info.get('LastUsedDate')

                if last_used_date is None:
                    findings.append({
                        'user': username,
                        'key_id': key_id,
                        'issue': 'Access key has never been used',
                        'severity': 'MEDIUM',
                        'age_days': age_days
                    })
                elif age_days > STALE_THRESHOLD_DAYS:
                    findings.append({
                        'user': username,
                        'key_id': key_id,
                        'issue': f'Access key is older than {STALE_THRESHOLD_DAYS} days',
                        'severity': 'MEDIUM',
                        'age_days': age_days,
                        'last_used': str(last_used_date)
                    })

    return findings

if __name__ == "__main__":
    results = check_stale_access_keys()
    for finding in results:
        print(finding)