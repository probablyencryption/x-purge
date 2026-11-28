import http from 'node:http';
const N=30, posts=[];
for(let i=0;i<N;i++){const id=String(1000000000000000000n+BigInt(i)*1000n);
 posts.push({id,text:`post ${i}`,created_at:new Date(Date.UTC(2015,0,1+i)).toISOString(),
  ...(i%7===3?{referenced_tweets:[{type:'retweeted',id:'9'+id.slice(1)}]}:i%5===1?{referenced_tweets:[{type:'replied_to',id:'1'}]}:{})});}
posts.reverse(); // newest first
let dcount=0; const deleted=new Set(), log=[];
http.createServer((q,s)=>{let b='';q.on('data',d=>b+=d);q.on('end',()=>{
 const u=new URL(q.url,'http://x'); const send=(c,o,h={})=>{s.writeHead(c,{'content-type':'application/json','x-rate-limit-limit':'50','x-rate-limit-remaining':String(50-(dcount%15)),'x-rate-limit-reset':String(Math.floor(Date.now()/1000)+900),...h});s.end(JSON.stringify(o));};
 log.push(q.method+' '+u.pathname);
 if(u.pathname==='/_log')return send(200,{log,deleted:[...deleted]});
 if(u.pathname==='/2/oauth2/token'){const p=new URLSearchParams(b);return send(200,{access_token:'acc-'+Date.now(),refresh_token:'ref-'+Date.now(),expires_in:7200,grant:p.get('grant_type')});}
 if(u.pathname==='/2/users/me')return send(200,{data:{id:'42',username:'MannuFerrero',public_metrics:{tweet_count:N}}});
 let m;
 if(q.method==='GET'&&(m=u.pathname.match(/^\/2\/users\/42\/tweets$/))){const start=+(u.searchParams.get('pagination_token')||0);const page=posts.slice(start,start+12);
   return send(200,{data:page,meta:start+12<N?{next_token:String(start+12)}:{}});}
 if(q.method==='DELETE'){dcount++;
   if(!process.env.NOERR&&dcount===2)return send(403,{title:'Forbidden',detail:'Your account is temporarily locked.',type:'about:blank'});
   if(!process.env.NOERR&&dcount===4)return send(429,{title:'Too Many Requests'},{'x-rate-limit-remaining':'0'});
   if(m=u.pathname.match(/^\/2\/tweets\/(\d+)$/)){deleted.add(m[1]);return send(200,{data:{deleted:true}});}
   if(m=u.pathname.match(/^\/2\/users\/42\/retweets\/(\d+)$/)){deleted.add('rt:'+m[1]);return send(200,{data:{retweeted:false}});}}
 send(404,{title:'Not Found'});});}).listen(9999,'127.0.0.1',()=>console.log('mock up'));
