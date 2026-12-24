"""Hand-labeled synthetic scenarios; exact rule set per scenario."""
import json
from demo import event
from engine import correlate,normalize
def failures(times,**kw):return [event(i,"login_failed",**kw) for i in times]
B="AUTH_BURST"; S="AUTH_SUCCESS_AFTER_FAILURES"; M="MALWARE_SIGNAL"; P="PRIVILEGE_CHANGE"
CASES=[
 ("normal", [event(0,"login_success"),event(2,"file_access")],set()),
 ("four_failures",failures(range(4)),set()),
 ("five_failures",failures(range(5)),{B}),
 ("ten_minute_boundary",failures([0,2,4,8,10]),{B}),
 ("outside_window",failures([0,2,4,8,11]),set()),
 ("success_after_five",failures(range(5))+[event(5,"login_success")],{B,S}),
 ("success_after_four",failures(range(4))+[event(5,"login_success")],set()),
 ("success_resets",failures([0,1,2])+[event(3,"login_success")]+failures([4,5,6]),set()),
 ("different_account",failures(range(4))+[event(4,"login_failed",account="other")],set()),
 ("different_ip",failures(range(4))+[event(4,"login_failed",ip="192.0.2.99")],set()),
 ("different_asset",failures(range(4))+[event(4,"login_failed",asset="other")],set()),
 ("malware", [event(0,"malware_detected")],{M}),
 ("privilege", [event(0,"privilege_changed")],{P}),
 ("service_error_only",[event(0,"service_error")],set()),
 ("combined",failures(range(5))+[event(5,"login_success"),event(6,"malware_detected"),event(7,"privilege_changed")],{B,S,M,P}),
 ("out_of_order",list(reversed(failures(range(5)))),{B}),
 ("case_normalization",failures(range(4))+[event(4,"login_failed",account="ANALISTA.DEMO")],{B}),
 ("source_mismatch_success",failures(range(5))+[event(5,"login_success",ip="203.0.113.2")],{B}),
 ("late_success",failures(range(5))+[event(15,"login_success")],{B}),
 ("detail_not_a_detection",[event(0,"file_access",detail="malware login_failed")],set()),
]
def evaluate():
    results=[]
    for name,events,expected in CASES:
        normalized=[{**normalize(e),"id":i+1} for i,e in enumerate(events)]
        actual={a["rule"] for a in correlate(normalized)}
        results.append({"scenario":name,"expected":sorted(expected),"actual":sorted(actual),"pass":actual==expected})
    return {"scenarios":len(results),"passed":sum(r["pass"] for r in results),"results":results,
            "limitations":"Cenários sintéticos criados com as regras; não medem detecção de ataques reais nem acurácia da IA."}
if __name__=="__main__":
    r=evaluate();print(json.dumps(r,ensure_ascii=True,indent=2));raise SystemExit(r["passed"]!=r["scenarios"])
