from s3_check import check_s3_public_access
from iam_check import check_iam_overly_permissive
from iam_keys_check import check_stale_access_keys
from datetime import datetime

def generate_report():
    print("=" * 60)
    print("AWS Cloud Security Misconfiguration Scan")
    print(f"Run at: {datetime.now().isoformat()}")
    print("=" * 60)

    all_findings = []
    all_findings += check_s3_public_access()
    all_findings += check_iam_overly_permissive()
    all_findings += check_stale_access_keys()

    if not all_findings:
        print("\nNo misconfigurations found. Account looks clean.\n")
        return

    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    all_findings.sort(key=lambda f: severity_order.get(f['severity'], 99))

    print(f"\nTotal findings: {len(all_findings)}\n")
    for finding in all_findings:
        print(f"[{finding['severity']}] {finding.get('issue')}")
        for key, value in finding.items():
            if key not in ('severity', 'issue'):
                print(f"    {key}: {value}")
        print()

if __name__ == "__main__":
    generate_report()