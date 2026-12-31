#!/usr/bin/env python3
"""Render genuine saved HTTP evidence as report pages, not scanner screenshots.
Requires reportlab and Poppler pdftoppm. Run from repository root.
"""
import json, subprocess
from pathlib import Path
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
r=json.loads(Path("evidence/results.json").read_text())
out=Path("evidence")
images=Path("evidence/images")
images.mkdir(exist_ok=True)
pdf=out/"actual-http-evidence.pdf"
c=canvas.Canvas(str(pdf), pagesize=(864,540))
c.setTitle("Loopback HTTP Security Assessment — Actual Recorded Evidence")
navy="#112539"; dark="#233C52"; teal="#16786F"; light="#F4F7FA"; gray="#537087"; white="#FFFFFF"; red="#A33232"; green="#176B4E"
def rect(x,y,w,h,color): c.setFillColor(HexColor(color)); c.rect(x,y,w,h,fill=1,stroke=0)
def text(x,y,s,size=12,font="Helvetica",color=navy):
    c.setFillColor(HexColor(color)); c.setFont(font,size); c.drawString(x,y,s)
def page(title,sub,no):
    rect(0,0,864,540,light); rect(0,440,864,100,navy)
    text(34,512,"ACTUAL LAB EVIDENCE  /  HTTP CONFIGURATION REVIEW",11,"Helvetica-Bold","#89D9CE")
    text(34,477,title,27,"Helvetica-Bold",white); text(34,454,sub,10,"Helvetica",white)
    text(34,17,"Rendered from recorded Python HTTP results; not a Burp Suite or ZAP screenshot.",9,"Helvetica",gray)
    text(815,17,str(no),10,"Helvetica-Bold",gray)
def kv(x,y,title,value,color):
    rect(x,y,251,65,white); text(x+14,y+41,title,11,"Helvetica-Bold",gray); text(x+14,y+15,value,23,"Helvetica-Bold",color)
before=sum(x["baseline"] for x in r["checks"]); after=sum(x["retest"] for x in r["checks"]); n=len(r["checks"])
page("Security control verification",r["timestamp_utc"]+"  ·  Python http.client  ·  loopback only",1)
kv(34,356,"BASELINE CONTROLS PASSED",f"{before} / {n}",red);kv(306,356,"RETEST CONTROLS PASSED",f"{after} / {n}",green);kv(579,356,"HTTP RESPONSE STATUS",f"{r['baseline']['status']} → {r['retest']['status']}",teal)
rect(34,92,796,246,white); rect(34,310,796,28,dark)
text(48,319,"CONFIGURATION CONTROL",10,"Helvetica-Bold",white); text(543,319,"BASELINE",10,"Helvetica-Bold",white);text(700,319,"RETEST",10,"Helvetica-Bold",white)
y=283
for row in r["checks"]:
    text(48,y,row["control"],13,"Helvetica",navy)
    for x,key in [(543,"baseline"),(700,"retest")]:
        ok=row[key]; text(x,y,"PASS" if ok else "FAIL",12,"Helvetica-Bold",green if ok else red)
    c.setStrokeColor(HexColor("#DFE8F0")); c.line(48,y-10,816,y-10); y-=29
text(34,63,"Scope: self-contained training server. Configuration observations only; no exploitation demonstrated.",11,"Helvetica",dark)
text(34,46,"TLS, HSTS and Secure cookie behavior were not tested in this HTTP-only lab.",10,"Helvetica",gray); c.showPage()
for i,(key,title,description,col,passed) in enumerate([("baseline","Baseline HTTP response","Initial configuration: intentionally omitted controls",red,before),("retest","Hardened HTTP response","Same lab after adding the six tested configuration controls",green,after)],2):
    data=r[key]
    page(title,description,i)
    text(34,407,"TARGET  "+data["target"],13,"Helvetica-Bold",navy)
    text(34,383,f"Control checks: {passed}/{n} passed   |   HTTP {data['status']} {data['reason']}",14,"Helvetica-Bold",col)
    rect(34,101,796,260,white); rect(34,329,796,32,dark)
    text(49,340,"RECORDED RESPONSE HEADERS",12,"Helvetica-Bold",white)
    y=306
    text(49,y,f"HTTP/1.0 {data['status']} {data['reason']}",12,"Courier-Bold"); y-=23
    for k,v in data["headers"].items():
        line=f"{k}: {v}"; text(49,y,line,11,"Courier",navy); y-=21
    text(34,76,"Complete response body and headers are retained in the accompanying raw evidence text and JSON files.",10,"Helvetica",gray)
    text(34,57,"No client system, credentials, or external network was involved.",10,"Helvetica",gray)
    c.showPage()
c.save()
for i,name in enumerate(["01-assessment-results","02-baseline-http","03-retest-http"],1):
    subprocess.run(["pdftoppm","-f",str(i),"-l",str(i),"-singlefile","-scale-to-x","1440","-scale-to-y","900","-png",str(pdf),str(images/name)],check=True)
