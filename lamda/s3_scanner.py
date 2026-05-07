import boto3
import json
from datetime import datetime, timezone


def lambda_handler(event, context):
    s3 = boto3.client('s3')
    findings = []

    # Get all buckets
    response = s3.list_buckets()
    buckets = response.get('Buckets', [])
    print(f"Scanning {len(buckets)} S3 bucket(s)...")

    for bucket in buckets:
        bucket_name = bucket['Name']
        print(f"Checking bucket: {bucket_name}")

        # 1. Check public access block settings
        try:
            public_access = s3.get_public_access_block(Bucket=bucket_name)
            config = public_access['PublicAccessBlockConfiguration']
            
            if not all([
                config.get('BlockPublicAcls', False),
                config.get('IgnorePublicAcls', False),
                config.get('BlockPublicPolicy', False),
                config.get('RestrictPublicBuckets', False)
            ]):
                findings.append({
                    'severity': 'CRITICAL',
                    'check': 'public_access_enabled',
                    'resource': bucket_name,
                    'detail': f"Bucket {bucket_name} does not have all public access blocks enabled"
                })
        except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
            findings.append({
                'severity': 'CRITICAL',
                'check': 'no_public_access_block',
                'resource': bucket_name,
                'detail': f"Bucket {bucket_name} has no public access block configuration"
            })
        except Exception as e:
            print(f"Error checking public access for {bucket_name}: {e}")

        # 2. Check encryption
        try:
            s3.get_bucket_encryption(Bucket=bucket_name)
        except s3.exceptions.ServerSideEncryptionConfigurationNotFoundError:
            findings.append({
                'severity': 'HIGH',
                'check': 'encryption_disabled',
                'resource': bucket_name,
                'detail': f"Bucket {bucket_name} does not have default encryption enabled"
            })
        except Exception as e:
            print(f"Error checking encryption for {bucket_name}: {e}")

        # 3. Check versioning
        try:
            versioning = s3.get_bucket_versioning(Bucket=bucket_name)
            status = versioning.get('Status', '')
            if status != 'Enabled':
                findings.append({
                    'severity': 'MEDIUM',
                    'check': 'versioning_disabled',
                    'resource': bucket_name,
                    'detail': f"Bucket {bucket_name} does not have versioning enabled"
                })
        except Exception as e:
            print(f"Error checking versioning for {bucket_name}: {e}")

        # 4. Check logging
        try:
            logging_config = s3.get_bucket_logging(Bucket=bucket_name)
            if 'LoggingEnabled' not in logging_config:
                findings.append({
                    'severity': 'MEDIUM',
                    'check': 'logging_disabled',
                    'resource': bucket_name,
                    'detail': f"Bucket {bucket_name} does not have access logging enabled"
                })
        except Exception as e:
            print(f"Error checking logging for {bucket_name}: {e}")

        # 5. Check bucket policy for public access
        try:
            policy_status = s3.get_bucket_policy_status(Bucket=bucket_name)
            if policy_status['PolicyStatus'].get('IsPublic', False):
                findings.append({
                    'severity': 'CRITICAL',
                    'check': 'public_bucket_policy',
                    'resource': bucket_name,
                    'detail': f"Bucket {bucket_name} has a public bucket policy"
                })
        except Exception as e:
            if 'NoSuchBucketPolicy' in str(e):
                pass
            else:
                print(f"Error checking bucket policy for {bucket_name}: {e}")
            pass
        except Exception as e:
            print(f"Error checking bucket policy for {bucket_name}: {e}")

    # Build report
    report_data = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'buckets_scanned': len(buckets),
        'total_findings': len(findings),
        'critical': len([f for f in findings if f['severity'] == 'CRITICAL']),
        'high': len([f for f in findings if f['severity'] == 'HIGH']),
        'medium': len([f for f in findings if f['severity'] == 'MEDIUM']),
        'findings': findings
    }

    print(json.dumps(report_data, indent=2))
    return report_data