"""Generate one deliberately unsafe, test-only candidate-validation bypass."""
from pathlib import Path
import argparse

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    source = Path(args.source).read_text()
    needle = 'if (!SameCommit(wanted, proposed)) return Error::ArithmeticMismatch;'
    if source.count(needle) != 1:
        raise SystemExit('Witness mutation seam changed; review the control explicitly')
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source.replace(needle, '/* TEST MUTANT: trusts the proposed candidate. */'))

if __name__ == '__main__':
    main()
