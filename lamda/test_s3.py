from s3_scanner import lambda_handler

print("=" * 50)
print("S3 SECURITY SCAN — LOCAL TEST")
print("=" * 50)

result = lambda_handler({}, {})

print("\n" + "=" * 50)
print("SUMMARY")
print("=" * 50)
print(f"Buckets scanned  : {result['buckets_scanned']}")
print(f"Total findings   : {result['total_findings']}")
print(f"Critical         : {result['critical']}")
print(f"High             : {result['high']}")
print(f"Medium           : {result['medium']}")

if result['findings']:
    print("\nFINDINGS:")
    for f in result['findings']:
        print(f"  {f['severity']:8} | {f['check']:25} | {f['resource']}")
else:
    print("\n✅ No findings — all buckets secure!")