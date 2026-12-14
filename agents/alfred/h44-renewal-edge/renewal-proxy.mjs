// H4.3 attempt04 incremental owner assets derived from attempt03; same protected Core runtime.
// Same Access/VPC transport as H3.12. No local media or companion RPC at edge.
const MAX_BODY = 131072;
const ASSETS = Object.freeze({});
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const GET_DYNAMIC = new RegExp("^/api/(projects/"+UUID+"/recipe|recipes/"+UUID+")$");
const GET = new Set(["/auth/login","/auth/callback","/health","/api/me","/api/projects"]);
const POST = new Set(["/auth/logout",...["invite","invite-approve","admission-context","admission","renewal-status"].map(x=>"/api/companion/"+x)]);
function ownerAsset(path) {
  const [type,body]=ASSETS[path];
  return new Response(body,{headers:{
    "Content-Type":type,"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY",
    "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Permissions-Policy":"camera=(), microphone=(), geolocation=()"
  }});
}
const deny = (status=403) => new Response("Unavailable", {status, headers:{"Cache-Control":"no-store","Content-Type":"text/plain","X-Content-Type-Options":"nosniff"}});
export default {
  async fetch(request, env, ctx) {
    // Provider-validated Access context, not a client-supplied identity header.
    if (!env.PUBLIC_ORIGIN || !env.ACCESS_AUD || !ctx.access || ctx.access.aud !== env.ACCESS_AUD || !env.CORE) return deny();
    const url = new URL(request.url);
    if (url.origin !== env.PUBLIC_ORIGIN || url.pathname.length+url.search.length > 8192 || url.pathname.startsWith("//")) return deny();
    if (!["GET","POST"].includes(request.method)) return deny(405);
    if (url.search && url.pathname !== "/auth/callback") return deny(400);
    if (url.pathname==="/" && request.method==="GET") return deny(503); // Browser maintenance adapter is not yet attached.
    if (Object.hasOwn(ASSETS,url.pathname)) {
      if(request.method!=="GET")return deny(405);
      return ownerAsset(url.pathname);
    }
    if (request.method==="GET" ? !GET.has(url.pathname) : !POST.has(url.pathname)) return deny(404);
    // Fail closed for requests identified as Worker subrequests. Runtime
    // provider provenance remains a separate real deployment gate.
    if(request.headers.has("CF-Worker")) return deny();
    const headers=new Headers();
    if(url.pathname==="/api/companion/admission"){
      if(request.headers.has("CF-Connecting-IPv6") || request.headers.has("CF-Pseudo-IPv4")) return deny();
      const ip=request.headers.get("CF-Connecting-IP");
      if(!ip || !/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(ip)) return deny();
      const [a,b,c,d]=ip.split(".").map(Number);
      if([a,b,c,d].some(x=>x>255) || a===0 || a===10 || a===127 || a>=224 ||
          (a===100 && b>=64 && b<=127) || (a===169 && b===254) ||
          (a===172 && b>=16 && b<=31) || (a===192 && (b===0 || b===168 || (b===88&&c===99))) ||
          (a===198 && (b===18 || b===19 || (b===51&&c===100))) ||
          (a===203 && b===0 && c===113)) return deny();
      headers.set("X-Montara-Admission-IPv4",ip);
    }
    for (const k of ["accept","origin","content-type"]) {
      const v=request.headers.get(k);
      if(v!==null) headers.set(k,v);
    }
    // Forward only Core's host-only cookies, preserving duplicates for Core to reject.
    const raw=request.headers.get("cookie") || "";
    if(raw.length>16384) return deny(400);
    const coreCookies=raw.split(";").map(s=>s.trim()).filter(s=>/^__Host-montara-(session|login)=/.test(s));
    if(coreCookies.length) headers.set("cookie",coreCookies.join("; "));
    let body;
    if(request.method==="POST") {
      if(headers.get("origin")!==env.PUBLIC_ORIGIN || headers.get("content-type")!=="application/json") return deny(403);
      const n=request.headers.get("content-length");
      if(!n || !/^[0-9]{1,6}$/.test(n) || Number(n)<1 || Number(n)>MAX_BODY || !request.body) return deny(413);
      // Bound input before buffering; no upload endpoint.
      const reader=request.body.getReader(), chunks=[];
      let total=0;
      try {
        while(true) {
          const {done,value}=await reader.read();
          if(done) break;
          total+=value.byteLength;
          if(total>MAX_BODY || total>Number(n)) {await reader.cancel();return deny(413);}
          chunks.push(value);
        }
      } catch {return deny(400);}
      if(total!==Number(n)) return deny(400);
      body=new Uint8Array(total);
      let offset=0;
      for(const chunk of chunks){body.set(chunk,offset);offset+=chunk.byteLength;}
      if(url.pathname==="/api/projects") {
        try {
          const value=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(body));
          if(!value||Object.keys(value).sort().join(",")!=="name,session_context"||value.name!=="H4.3 Stage ensayo físico"||typeof value.session_context!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(value.session_context))return deny(400);
        } catch {return deny(400);}
      }
      // Fixed-length body; preflight actual VPC transport preserves Content-Length.
    }
    try {
      // The VPC Service fixes the destination; URL authority only supplies Host.
      // HTTP only for the local final hop from cloudflared to Core loopback.
      const upstream=await env.CORE.fetch(new Request("http://"+url.host+url.pathname+url.search,{method:request.method,headers,body,redirect:"manual"}));
      const out=new Headers(upstream.headers);
      out.set("Cache-Control","private, no-store");
      // Copy separate Set-Cookie fields explicitly, never collapse them into one.
      const cookies=typeof upstream.headers.getSetCookie==="function" ? upstream.headers.getSetCookie() : upstream.headers.getAll("Set-Cookie");
      out.delete("Set-Cookie");
      for(const c of cookies) out.append("Set-Cookie",c);
      return new Response(upstream.body,{status:upstream.status,statusText:upstream.statusText,headers:out});
    } catch {
      return deny(502);
    }
  }
};
