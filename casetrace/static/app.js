const $ = id => document.getElementById(id);
let current;
let format = "json";
async function api(path, body) {
  $("status").textContent = "Working…";
  try {
    const response = await fetch(path, body ? {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)} : {});
    const data = await response.json();
    if (!response.ok) throw new Error(JSON.stringify(data.detail));
    $("status").textContent = "Complete";
    return data;
  } catch(error) {
    $("status").textContent = error.message;
    throw error;
  }
}
function show(data) {
  current = data;
  $("result").hidden = false;
  $("summary").replaceChildren();
  const payload = data.payload || data;
  if(payload.counts) {
    const group = document.createElement("div"); group.className = "counts";
    for(const [severity,count] of Object.entries(payload.counts)) {
      const item=document.createElement("div"); item.className="count";
      const number=document.createElement("strong"); number.textContent=count;
      item.append(number,document.createTextNode(severity)); group.append(item);
    }
    $("summary").append(group);
  }
  $("output").textContent = JSON.stringify(payload,null,2);
  $("explain").hidden = data.kind !== "investigation";
}
function action(id, task) {
  $(id).onclick = async () => {
    $(id).disabled = true;
    try { await task(); } catch(error) { $("status").textContent = error.message; }
    finally { $(id).disabled = false; }
  };
}
document.querySelectorAll("[data-view]").forEach(button => button.onclick=()=>{
  document.querySelectorAll("[data-view]").forEach(item => {
    if (item === button) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
  ["assess","investigate","models","history"].forEach(id=>$(id).hidden=id!==button.dataset.view);
  $("result").hidden=true;
});
action("before",async()=>show(await api("/api/assess/demo",{path:"/demo/before"})));
action("after",async()=>show(await api("/api/assess/demo",{path:"/demo/after"})));
action("import",async()=>show(await api("/api/assess/import",JSON.parse($("snapshot").value))));
action("run",async()=>show(await api("/api/investigate",{content:$("events").value,format})));
action("evaluate",async()=>show(await api("/api/models")));
action("explain",async()=>show(await api("/api/records/"+current.id+"/explain",{})));
action("refresh",async()=>{
  const records=await api("/api/records"); $("records").replaceChildren();
  for(const record of records) {
    const button=document.createElement("button");
    button.textContent=record.kind+" · "+new Date(record.created).toLocaleString();
    button.onclick=()=>show(record); $("records").append(button);
  }
});
$("logs").onchange=async()=>{
  const file=$("logs").files[0];
  if(!file)return;
  if(file.size>1000000){$("status").textContent="Maximum file size is 1 MB.";return;}
  format=file.name.endsWith(".csv")?"csv":"json"; $("events").value=await file.text();
};
$("sample").onclick=()=>{
  format="json";
  $("events").value=JSON.stringify([
    {timestamp:"2026-01-10T10:00:00Z",asset:"demo-portal",actor:"demo-admin",action:"login",request_id:"request-1",status:200,duration_ms:32,bytes_sent:1200},
    {timestamp:"2026-01-10T10:00:03Z",asset:"demo-portal",actor:"demo-admin",action:"policy_updated",request_id:"request-1",status:200,duration_ms:840,bytes_sent:22000}
  ],null,2);
};
$("download").onclick=()=>{
  const url=URL.createObjectURL(new Blob([JSON.stringify(current,null,2)],{type:"application/json"}));
  const link=document.createElement("a");link.href=url;link.download="casetrace-report.json";link.click();URL.revokeObjectURL(url);
};
$("print").onclick=()=>window.print();
action("scanwebsite", async()=>{
  if(!$("authorized").checked) throw new Error("Confirm authorization for this website.");
  show(await api("/api/assess/website",{url:$("website").value,authorized:true}));
});
