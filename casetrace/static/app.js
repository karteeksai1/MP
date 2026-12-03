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
    loadWebsites();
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
  ["websites","assess","investigate","models","history"].forEach(id=>$(id).hidden=id!==button.dataset.view);
  $("result").hidden=true;
});
action("before",async()=>show(await api("/api/assess/demo",{path:"/demo/before"})));
action("after",async()=>show(await api("/api/assess/demo",{path:"/demo/after"})));
action("import",async()=>show(await api("/api/assess/import",JSON.parse($("snapshot").value))));
action("run",async()=>show(await api("/api/investigate",{content:$("events").value,format:$("ingest-type").value==="structured"?format:$("ingest-type").value})));
action("evaluate",async()=>show(await api("/api/models")));
action("evaluate-dataset",async()=>{
 const file=$("dataset-file").files[0];if(!file)throw new Error("Choose a labeled CSV file.");
 if(file.size>1000000)throw new Error("Maximum file size is 1 MB.");
 show(await api("/api/models/evaluate-dataset",{content:await file.text(),dataset_name:$("dataset-name").value||file.name,label_column:$("label-column").value||"label"}));
});
action("simulation",async()=>show(await api("/api/simulations/credential_to_exfiltration/evaluate")));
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

async function loadWebsites(){
 const sites=await api("/api/websites");const list=$("website-list");list.replaceChildren();
 for(const site of sites){const button=document.createElement("button");button.textContent=site.origin+" · "+site.assessment_count+" assessments";button.onclick=()=>openWebsite(site.id);list.append(button);}
}
async function openWebsite(id){
 const site=await api("/api/websites/"+id);const root=$("website-detail");root.replaceChildren();
 const title=document.createElement("h3");title.textContent=site.origin+" · Latest findings";root.append(title);
 const counts=document.createElement("div");counts.className="counts";
 for(const [severity,count] of Object.entries(site.latest.payload.counts)){const item=document.createElement("div");item.className="count";const n=document.createElement("strong");n.textContent=count;item.append(n,document.createTextNode(severity));counts.append(item);}root.append(counts);
 for(const finding of site.latest.payload.findings){const article=document.createElement("article");const h=document.createElement("h3");h.textContent=finding.severity.toUpperCase()+" · "+finding.title;const evidence=document.createElement("p");evidence.textContent=finding.evidence;const fix=document.createElement("p");fix.textContent="Suggested fix: "+finding.fix;article.append(h,evidence,fix);root.append(article);}
 if(site.suggestions.length){const h=document.createElement("h3");h.textContent="Priority suggestions";root.append(h);for(const suggestion of site.suggestions){const p=document.createElement("p");p.textContent="• "+suggestion;root.append(p);}}
 const history=document.createElement("p");history.textContent="Assessment history: "+site.assessments.length+" runs. Latest "+new Date(site.latest.created).toLocaleString();root.append(history);
}
document.querySelector('[data-view="websites"]').onclick=async()=>{document.querySelectorAll("[data-view]").forEach(b=>b.removeAttribute("aria-current"));document.querySelector('[data-view="websites"]').setAttribute("aria-current","page");["websites","assess","investigate","models","history"].forEach(id=>$(id).hidden=id!=="websites");$("result").hidden=true;await loadWebsites();};
loadWebsites();
