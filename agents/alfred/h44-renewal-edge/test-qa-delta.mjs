import assert from "node:assert/strict";
import {requireHumanClick,requireExchangeFolder} from "./renewal.mjs";
const epoch="00000000-0000-4000-8000-000000000004";
const focused={visibilityState:"visible",hasFocus:()=>true};
requireHumanClick({isTrusted:true},focused);
for(const [event,doc] of [
 [{isTrusted:false},focused],
 [{isTrusted:true},{...focused,visibilityState:"hidden"}],
 [{isTrusted:true},{...focused,hasFocus:()=>false}]
]) assert.throws(()=>requireHumanClick(event,doc),/STOP_PRESERVE/);
const dir=(name,rows)=>({kind:"directory",name,async *entries(){yield* rows;}});
const plan=[["plan.json",{kind:"file"}]];
await requireExchangeFolder(dir("exchange-"+epoch,plan));
for(const [name,rows] of [
 [epoch,plan],["maintenance",plan],["MontaraV2Lab",plan],
 ["exchange-"+epoch,[]],["exchange-"+epoch,[...plan,["new-profile",{kind:"directory"}]]],
 ["exchange-"+epoch,[...plan,["unexpected.json",{kind:"file"}]]],
 ["exchange-"+epoch,[["plan.json",{kind:"directory"}]]]
]) await assert.rejects(()=>requireExchangeFolder(dir(name,rows)),/STOP_PRESERVE/);
console.log("QA109_FOCAL_DELTA=PASS HUMAN_CLICK_VISIBLE_FOCUS SEPARATE_EXCHANGE_NAME PLAN_ONLY NEGATIVES");
console.log("MOCK_DOM_AND_FOLDER NO_REAL_NTFS NO_WAN");
