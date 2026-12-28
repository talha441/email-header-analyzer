#!/usr/bin/env python3
import argparse,json,re,sys
def analyze(text):
    low=text.lower();score=0;reasons=[]
    for name in ("spf","dkim","dmarc"):
        m=re.search(name+r"=(pass|fail|softfail|neutral|none)",low)
        if not m:score+=15;reasons.append(f"No {name.upper()} result found")
        elif m.group(1)!="pass":score+=25;reasons.append(f"{name.upper()}={m.group(1)}")
        else:reasons.append(f"{name.upper()}=pass")
    frm=re.search(r"^from:.*?([\w.+-]+@[\w.-]+)",low,re.M);ret=re.search(r"^return-path:\s*<?([\w.+-]+@[\w.-]+)",low,re.M)
    if frm and ret and frm.group(1).split("@")[-1]!=ret.group(1).split("@")[-1]:score+=25;reasons.append("From and Return-Path domains differ")
    if low.count("received:")>8:score+=10;reasons.append("Many Received hops")
    score=min(100,score);return {"risk_score":score,"level":"High risk" if score>=60 else "Suspicious" if score>=30 else "Lower risk","reasons":reasons}
def main():
    a=argparse.ArgumentParser();a.add_argument("file",help="text file with raw headers, or - for stdin");a.add_argument("--json",action="store_true");x=a.parse_args()
    text=sys.stdin.read() if x.file=="-" else open(x.file,encoding="utf-8",errors="ignore").read();r=analyze(text)
    print(json.dumps(r,indent=2) if x.json else f"Risk {r['risk_score']}/100 {r['level']}\n" + "\n".join(" - "+i for i in r["reasons"]));return 0
if __name__=="__main__":sys.exit(main())
