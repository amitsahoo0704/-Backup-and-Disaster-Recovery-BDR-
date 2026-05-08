import importlib,traceback
try:
    mod = importlib.import_module('app')
    print('imported app OK')
except Exception:
    traceback.print_exc()
    raise
