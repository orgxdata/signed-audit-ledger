"""Independent offline public-only verifier. Never imports a writer or adapter."""
import argparse
import json
from pathlib import Path
from .core import loads, read_export, verify_events, digest


def verify_bundle(events,trust,checkpoint=None):
    pinned=loads(Path(trust).read_bytes())
    result=verify_events(read_export(events),pinned,None if checkpoint is None else loads(Path(checkpoint).read_bytes()))
    return {**result,'integrity_valid':True,'operations_settled':not result['pending'],
            'trust_sha256':digest(pinned),'time_assurance':'untrusted_recorder_local_clock',
            'scope':'evidence_integrity_and_core_authorization; live_artifacts_not_read'}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--events',required=True);p.add_argument('--trust',required=True);p.add_argument('--checkpoint')
    a=p.parse_args(argv)
    try:
        result=verify_bundle(a.events,a.trust,a.checkpoint)
        print(json.dumps(result,indent=2));return 0 if result['operations_settled'] else 1
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print(json.dumps({'integrity_valid':False,'error':str(exc)}));return 2

if __name__=='__main__':raise SystemExit(main())
