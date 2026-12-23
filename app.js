const sampleEvents = [
  {name:"Repeated connection attempts",source:"192.168.1.24",destination:"192.168.1.1",protocol:"TCP",severity:"high",time:"10:42:18",symbol:"↗"},
  {name:"Unusual DNS request volume",source:"192.168.1.18",destination:"8.8.8.8",protocol:"DNS",severity:"medium",time:"10:39:51",symbol:"⌕"},
  {name:"Unexpected outbound traffic",source:"192.168.1.31",destination:"203.0.113.42",protocol:"TCP",severity:"critical",time:"10:36:07",symbol:"⇧"},
  {name:"New device observed",source:"192.168.1.56",destination:"192.168.1.255",protocol:"UDP",severity:"low",time:"10:31:44",symbol:"⌖"},
  {name:"Unusual UDP packet pattern",source:"192.168.1.42",destination:"192.168.1.1",protocol:"UDP",severity:"medium",time:"10:28:12",symbol:"⌁"},
  {name:"Connection policy mismatch",source:"192.168.1.12",destination:"192.168.1.10",protocol:"TCP",severity:"high",time:"10:21:39",symbol:"◇"},
  {name:"DNS query to uncommon domain",source:"192.168.1.27",destination:"1.1.1.1",protocol:"DNS",severity:"low",time:"10:15:02",symbol:"⌕"},
  {name:"Repeated connection attempts",source:"192.168.1.24",destination:"192.168.1.1",protocol:"TCP",severity:"high",time:"10:08:26",symbol:"↗"}
];
const sampleAlerts = [
  {title:"Unexpected outbound traffic",detail:"192.168.1.31 → 203.0.113.42",severity:"critical",time:"10:36"},
  {title:"Repeated connection attempts",detail:"Source: 192.168.1.24",severity:"high",time:"10:42"},
  {title:"Connection policy mismatch",detail:"Source: 192.168.1.12",severity:"high",time:"10:21"},
  {title:"Unusual DNS request volume",detail:"Source: 192.168.1.18",severity:"medium",time:"10:39"}
];
const $ = (id) => document.getElementById(id);
const escapeHTML = (value) => String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[ch]));
let events = [...sampleEvents];

function renderEvents() {
  const query = $("eventSearch").value.trim().toLowerCase();
  const severity = $("severityFilter").value;
  const filtered = events.filter(event => {
    const matchesQuery = [event.name,event.source,event.destination,event.protocol].join(" ").toLowerCase().includes(query);
    return matchesQuery && (severity === "all" || event.severity === severity);
  });
  $("eventsBody").innerHTML = filtered.length ? filtered.map(event => `
    <tr>
      <td><span class="event-name"><span class="event-symbol">${escapeHTML(event.symbol || "•")}</span>${escapeHTML(event.name)}</span></td>
      <td><span class="ip">${escapeHTML(event.source)}</span></td>
      <td><span class="ip">${escapeHTML(event.destination)}</span></td>
      <td><span class="protocol-label">${escapeHTML(event.protocol)}</span></td>
      <td><span class="severity severity-${escapeHTML(event.severity)}">${escapeHTML(event.severity)}</span></td>
      <td>${escapeHTML(event.time)}</td>
    </tr>`).join("") : '<tr><td colspan="6" class="empty-row">No events match your filters.</td></tr>';
  $("eventCount").textContent = `Showing ${filtered.length} of ${events.length} sample events`;
  $("navEventCount").textContent = String(events.length).padStart(2,"0");
}
function renderAlerts() {
  $("alertList").innerHTML = sampleAlerts.map(alert => `
    <div class="alert-item">
      <span class="alert-marker ${escapeHTML(alert.severity)}"></span>
      <div class="alert-copy"><strong>${escapeHTML(alert.title)}</strong><small>${escapeHTML(alert.detail)}</small></div>
      <span class="alert-time">${escapeHTML(alert.time)}</span>
    </div>`).join("");
}
function drawTrafficChart() {
  const canvas = $("trafficChart");
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * ratio));
  canvas.height = Math.max(1, Math.floor(rect.height * ratio));
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  const w = rect.width, h = rect.height;
  const pad = {left:4,right:4,top:12,bottom:8};
  const chartW = w-pad.left-pad.right, chartH=h-pad.top-pad.bottom;
  ctx.font = "9px DM Sans";
  for(let i=0;i<4;i++){
    const y=pad.top+(chartH/3)*i;
    ctx.beginPath();ctx.moveTo(pad.left,y);ctx.lineTo(w-pad.right,y);
    ctx.strokeStyle="#263448";ctx.lineWidth=1;ctx.setLineDash([3,5]);ctx.stroke();ctx.setLineDash([]);
  }
  const values=[22,28,24,40,34,48,39,54,45,38,62,52,68,57,73,61,82,69,77,64,88,72,84,76];
  const base=[18,21,19,23,22,26,24,28,25,27,30,28,32,29,31,30,34,31,33,32,35,33,36,34];
  const point=(arr,i)=>({x:pad.left+(i/(arr.length-1))*chartW,y:pad.top+chartH-(arr[i]/100)*chartH});
  const area=ctx.createLinearGradient(0,pad.top,0,h);area.addColorStop(0,"rgba(75,156,255,.28)");area.addColorStop(1,"rgba(75,156,255,0)");
  ctx.beginPath();values.forEach((v,i)=>{const p=point(values,i);i?ctx.lineTo(p.x,p.y):ctx.moveTo(p.x,p.y)});ctx.lineTo(w-pad.right,h-pad.bottom);ctx.lineTo(pad.left,h-pad.bottom);ctx.closePath();ctx.fillStyle=area;ctx.fill();
  function line(data,color,width){ctx.beginPath();data.forEach((v,i)=>{const p=point(data,i);i?ctx.lineTo(p.x,p.y):ctx.moveTo(p.x,p.y)});ctx.strokeStyle=color;ctx.lineWidth=width;ctx.lineJoin="round";ctx.lineCap="round";ctx.stroke()}
  line(base,"#a78bfa",1.5);line(values,"#4b9cff",2);
  const last=point(values,values.length-1);ctx.beginPath();ctx.arc(last.x,last.y,3.5,0,Math.PI*2);ctx.fillStyle="#78bdff";ctx.fill();ctx.strokeStyle="#162c46";ctx.lineWidth=3;ctx.stroke();
}
function exportCSV(){
  const headers=["Event","Source IP","Destination IP","Protocol","Severity","Detected"];
  const rows=events.map(e=>[e.name,e.source,e.destination,e.protocol,e.severity,e.time]);
  const csv=[headers,...rows].map(row=>row.map(value=>'"'+String(value).replace(/"/g,'""')+'"').join(",")).join("\r\n");
  const blob=new Blob([csv],{type:"text/csv;charset=utf-8"});
  const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download="nids-sample-events.csv";a.click();URL.revokeObjectURL(url);
}
$("eventSearch").addEventListener("input",renderEvents);
$("severityFilter").addEventListener("change",renderEvents);
$("exportBtn").addEventListener("click",exportCSV);
$("refreshBtn").addEventListener("click",()=>{$("lastUpdated").textContent="Updated "+new Date().toLocaleTimeString();drawTrafficChart();});
$("dismissNotice").addEventListener("click",()=>document.querySelector(".notice").remove());
$("mobileMenu").addEventListener("click",()=>$("sidebar").classList.toggle("open"));
document.querySelectorAll(".nav-link").forEach(link=>link.addEventListener("click",()=>{$("sidebar").classList.remove("open");document.querySelectorAll(".nav-link").forEach(item=>item.classList.remove("active"));link.classList.add("active")}));
window.addEventListener("resize",drawTrafficChart);
renderEvents();renderAlerts();drawTrafficChart();
