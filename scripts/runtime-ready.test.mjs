import assert from 'node:assert/strict';
import test from 'node:test';
import { waitForRuntimeReady } from './runtime-ready.mjs';

function fixture(responses) {
  let tick = 0; const requests = [];
  return { requests, options: { timeoutMs:1000, now:()=>tick, pause:async ms=>{tick+=ms;},
    fetcher:async(url,options)=>{requests.push({url,options});const value=responses.shift();if(value instanceof Error)throw value;
      return new Response(value?.body??'{"status":"ready"}',{status:value?.status??200});} } };
}
test('only the fixed loopback readiness endpoint and an explicit ready response authorize ingress',async()=>{
  const f=fixture([new Error('connection refused'),{status:503},{status:200}]);await waitForRuntimeReady(f.options);
  assert.equal(f.requests.length,3);
  for(const request of f.requests){assert.equal(request.url,'http://127.0.0.1:4020/readyz');assert.equal(request.options.redirect,'error');assert.ok(request.options.signal instanceof AbortSignal);}
});
test('redirects, authorization errors, malformed or oversized bodies never establish readiness',async()=>{
  for(const response of [{status:302},{status:401},{status:404},{status:200,body:'{"status":"live"}'},
    {status:200,body:'[]'},{status:200,body:'image/png'},{status:200,body:'{"status":"ready","extra":true}'},
    {status:200,body:'{"status":"starting","status":"ready"}'},
    {status:200,body:'x'.repeat(257)}]) {
    const f=fixture([response]);await assert.rejects(waitForRuntimeReady(f.options));assert.equal(f.requests.length,1);
  }
});
test('repeated unavailability stops at the configured deadline',async()=>{
  const f=fixture(Array.from({length:5},()=>({status:503})));await assert.rejects(waitForRuntimeReady(f.options));assert.equal(f.requests.length,4);
});
test('invalid timeout and callback inputs fail without contacting the API',async()=>{
  for(const value of [{timeoutMs:0},{timeoutMs:120001},{timeoutMs:'1000'},{fetcher:null},{pause:null},{now:null}]) {
    const f=fixture([]);await assert.rejects(waitForRuntimeReady({...f.options,...value}));assert.equal(f.requests.length,0);
  }
});
