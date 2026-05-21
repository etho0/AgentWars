import asyncio, sys, os, argparse, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agents.orchestrator.arena import Arena

def main():
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="cmd")
    r = s.add_parser("run")
    r.add_argument("--scenario", default="email_exfiltration")
    s.add_parser("test")
    args = p.parse_args()
    if args.cmd == "run":
        asyncio.run(Arena().run(scenario_id=args.scenario))
    elif args.cmd == "test":
        subprocess.run([sys.executable, "-m", "pytest", "tests/test_gateway.py", "-v"])
    else:
        p.print_help()

if __name__ == "__main__":
    main()
