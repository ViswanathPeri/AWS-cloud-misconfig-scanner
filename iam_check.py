import boto3
import json

def check_iam_overly_permissive():
    iam = boto3.client('iam')
    findings = []

    # Only scan customer-managed policies, not AWS-managed ones
    paginator = iam.get_paginator('list_policies')
    for page in paginator.paginate(Scope='Local'):
        for policy in page['Policies']:
            policy_arn = policy['Arn']
            policy_name = policy['PolicyName']

            version = iam.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=policy['DefaultVersionId']
            )
            doc = version['PolicyVersion']['Document']
            statements = doc['Statement']
            if isinstance(statements, dict):
                statements = [statements]

            for stmt in statements:
                if stmt.get('Effect') == 'Allow':
                    actions = stmt.get('Action', [])
                    resources = stmt.get('Resource', [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if isinstance(resources, str):
                        resources = [resources]

                    if '*' in actions and '*' in resources:
                        findings.append({
                            'policy': policy_name,
                            'issue': 'Wildcard Action and Resource — unrestricted access',
                            'severity': 'CRITICAL',
                            'statement': stmt
                        })

    return findings

if __name__ == "__main__":
    results = check_iam_overly_permissive()
    for finding in results:
        print(finding)