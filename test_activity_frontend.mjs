// Offline test of the actual request lifecycle in main.js. DOM and network are
// mocked; a full Discord client/browser test is still needed for deployment.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const source = readFileSync(new URL('./activity/main.js', import.meta.url), 'utf8')
    .replace(/^import .*;\s*$/gm, '')
    .replace(/;connect\(\);\s*$/, ';');
function context(){
    const nodes=new Map();
    const dom={getElementById(id){if(!nodes.has(id))nodes.set(id,{textContent:'',hidden:false,disabled:false,addEventListener(){},setAttribute(){},classList:{toggle(){}}});return nodes.get(id);},querySelectorAll(){return [];}};
    const c=vm.createContext({document:dom,console,setTimeout:()=>1,clearTimeout(){},AbortController,renderSolo(){},initSolo(){}});
    vm.runInContext(source,c);
    vm.runInContext(`render=()=>{};stopped=false;token='old';generation=1;state={game:null};`,c);
    return c;
}
{
    const c=context();
    await vm.runInContext(`(async()=>{
      api=()=>new Promise((resolve,reject)=>{globalThis.rejectOld=reject;});
      const old=poll(1);
      generation=2;token='new';polling=false;
      rejectOld(Object.assign(new Error('Old session expired'),{status:403}));
      await old;
    })()`,c);
    assert.equal(vm.runInContext('token',c),'new');
    assert.equal(vm.runInContext('stopped',c),false);
    assert.equal(vm.runInContext('generation',c),2);
}
{
    const c=context();
    await vm.runInContext(`(async()=>{
      api=()=>new Promise(resolve=>{globalThis.resolveOld=resolve;});
      const old=poll(1);
      actionEpoch++;state={game:{revision:99}};
      resolveOld({game:{revision:1}});await old;
    })()`,c);
    assert.equal(vm.runInContext('state.game.revision',c),99);
}
{
    const c=context();
    await vm.runInContext(`(async()=>{
      api=async()=>{throw new Error('Temporary outage');};await poll(1);await poll(1);
    })()`,c);
    assert.equal(vm.runInContext('pollFailures',c),2);
    assert.equal(vm.runInContext('stopped',c),false);
}
{
    const c=context();
    await vm.runInContext(`(async()=>{
      api=()=>new Promise(resolve=>{globalThis.resolveOld=resolve;});
      const old=action('create',{kind:'tic_tac_toe'});
      generation=2;token='new';state={game:{revision:99}};busy=false;
      resolveOld({game:{revision:1}});await old;
    })()`,c);
    assert.equal(vm.runInContext('state.game.revision',c),99);
    assert.equal(vm.runInContext('token',c),'new');
}
console.log('4 frontend lifecycle regression tests passed (mocked network and DOM).');
