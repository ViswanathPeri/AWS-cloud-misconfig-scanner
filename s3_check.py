import boto3
from botocore.exceptions import ClientError

def check_s3_public_access():
    s3 = boto3.client('s3')
    findings = []

    response = s3.list_buckets()
    buckets = response['Buckets']

    for bucket in buckets:
        bucket_name = bucket['Name']
        try:
            pab = s3.get_public_access_block(Bucket=bucket_name)
            config = pab['PublicAccessBlockConfiguration']

            if not all(config.values()):
                findings.append({
                    'bucket': bucket_name,
                    'issue': 'Public access block not fully enabled',
                    'severity': 'HIGH',
                    'details': config
                })
        except ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                findings.append({
                    'bucket': bucket_name,
                    'issue': 'No public access block configuration found',
                    'severity': 'CRITICAL',
                    'details': 'Bucket has no public access block set at all'
                })
            else:
                print(f"Error checking {bucket_name}: {e}")

    return findings

if __name__ == "__main__":
    results = check_s3_public_access()
    for finding in results:
        print(finding)