import ssl, urllib.request, sys
ctx = ssl._create_unverified_context()
url = 'https://192.168.63.1:5000'
try:
    resp = urllib.request.urlopen(url, context=ctx, timeout=10)
    data = resp.read()
    print('STATUS', resp.getcode())
    print(data.decode('utf-8', 'replace'))
except Exception as e:
    print('ERROR', e)
    sys.exit(1)
