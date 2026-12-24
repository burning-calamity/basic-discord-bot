"""Offline regression tests for the actual game engines + Activity adapter.
Extract only the pure Python game/cipher definitions to avoid importing Discord
or starting the production bot. HTTP identity/instance endpoints are mocked.
Run: python test_activity.py
"""
from __future__ import annotations
import ast, asyncio, collections, copy, dataclasses, hashlib, itertools, math, random, re, secrets, sys, time, types, unittest
from pathlib import Path
from aiohttp.test_utils import TestClient, TestServer
from aiohttp import web
from activity_backend import ActivityService, Room


def load_engine():
    p=Path(__file__).with_name('discord_bot_full.py')
    tree=ast.parse(p.read_text(encoding='utf-8'))
    index={}
    for i,node in enumerate(tree.body):
        names=[]
        if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and not any(not isinstance(d,ast.Name) or d.id!='dataclass' for d in node.decorator_list): names=[node.name]
        if isinstance(node,ast.Assign): names=[t.id for t in node.targets if isinstance(t,ast.Name)]
        if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name): names=[node.target.id]
        if isinstance(node,ast.Expr) and isinstance(node.value,ast.Call) and isinstance(node.value.func,ast.Attribute) and isinstance(node.value.func.value,ast.Name) and node.value.func.value.id=='GAME_RULES' and node.value.func.attr=='update': names=['GAME_RULES']
        for name in names: index.setdefault(name,[]).append(i)
    roots=['game_engine_selftest','GAME_RULES','GAME_CRYPTO_TYPES','GAME_RACE_TYPES','GAME_QUIZ_TYPES','GAME_COOPERATIVE_TYPES','GAME_IDLE_SECONDS','ChatGame','game_render','game_apply_move','game_begin_state','game_touch','game_finish','game_answer_label','game_advance_race','game_remove_lobby_player','game_rematch_state','game_fleet_board']
    chosen=set(); todo=list(roots); seen=set()
    while todo:
        name=todo.pop()
        if name in seen: continue
        seen.add(name)
        for i in index.get(name,[]):
            chosen.add(i)
            todo.extend(n.id for n in ast.walk(tree.body[i]) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load))
    module=types.ModuleType('offline_game_engine');sys.modules[module.__name__]=module
    module.__dict__.update({m.__name__:m for m in [collections,hashlib,itertools,math,random,re,secrets,time]})
    module.__dict__.update(dataclass=dataclasses.dataclass,field=dataclasses.field,Path=Path)
    nodes=[ast.ImportFrom(module='__future__',names=[ast.alias(name='annotations')],level=0)]+[tree.body[i] for i in sorted(chosen)]
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),str(p),'exec'),module.__dict__)
    return module

E=load_engine()
async def global_setting(key):return key!='maintenance'
async def server_setting(guild,key):return True
E.get_global_setting=global_setting;E.get_server_setting=server_setting

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.s=ActivityService(E,'123','secret','bot-token',Path('.'))
        self.r=Room('test',None,{11,22,33},{11:'Alice',22:'Bob',33:'Charlie'})
    def action(self,uid,action,**kw):
        return self.s.transition(self.r,uid,{'action':action,'revision':self.r.game.revision if self.r.game else None,**kw})
    def begin(self,kind):
        self.r.game=None;self.action(11,'create',kind=kind,rounds=3);self.action(22,'join');self.action(11,'begin')
    def test_existing_engines(self):
        for _ in range(5): E.game_engine_selftest()
    def test_all_50_activity_games(self):
        self.assertEqual(len(E.GAME_RULES),50)
        for kind in E.GAME_RULES:
            with self.subTest(kind=kind):
                self.begin(kind)
                snap=self.s.snapshot(self.r,11)['game'];self.assertEqual(snap['kind'],kind);self.assertEqual(snap['phase'],'playing')
                self.assertNotIn('secret',snap);self.assertNotIn('locked',snap);self.assertNotIn('fleets',snap)
                if kind in E.GAME_RACE_TYPES:
                    for i in range(3): self.action(11,'move',value=self.r.game.secret)
                    self.assertEqual(self.r.game.phase,'finished')
    def test_stale_move_and_host(self):
        self.begin('tic_tac_toe'); rev=self.r.game.revision
        with self.assertRaises(ValueError):self.action(33,'move',value='1')
        with self.assertRaises(ValueError):self.action(22,'end')
        self.action(11,'move',value='1')
        with self.assertRaises(ValueError):self.s.transition(self.r,22,{'action':'move','value':'2','revision':rev})
        self.assertEqual(self.r.game.board[1],'.')
    def test_private_data(self):
        self.begin('rock_paper_scissors');private=self.action(11,'move',value='rock');self.assertIn('privately',private)
        self.assertNotIn('**rock**',self.s.snapshot(self.r,22)['game']['render']);self.assertNotIn('locked',self.s.snapshot(self.r,22)['game'])
        self.action(22,'move',value='scissors');self.assertIn('rock',self.s.snapshot(self.r,22)['event'])
        self.begin('memory');self.assertEqual(self.s.snapshot(self.r,11)['game']['board'],['?']*16)
        self.begin('battleship');self.assertIn('own_fleet',self.s.snapshot(self.r,11)['game']);self.assertNotIn('own_fleet',self.s.snapshot(self.r,33)['game']);self.assertNotEqual(self.s.snapshot(self.r,11)['game']['own_fleet'],'')
    def test_separate_instances(self):
        self.begin('tic_tac_toe');other=Room('other',None,{11,22});self.assertIsNone(self.s.snapshot(other,11)['game'])
    def test_rollback(self):
        self.begin('checkers');before=self.r.game.board.copy()
        with self.assertRaises(ValueError):self.action(11,'move',value='A1 B2')
        self.assertEqual(before,self.r.game.board)

class MockService(ActivityService):
    async def discord_json(self,method,path,**kwargs):
        if path=='/oauth2/token':return {'access_token':kwargs['data']['code']}
        if path=='/users/@me':return {'id':kwargs['headers']['Authorization'].split()[-1],'username':'Player'}
        return {'application_id':'123','instance_id':path.rsplit('/',1)[1],'location':{'kind':'pc'},'users':['11','22']}

class HTTPTests(unittest.IsolatedAsyncioTestCase):
    async def test_authenticated_room(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            dist=Path(d);(dist/'assets').mkdir();(dist/'index.html').write_text('test')
            s=MockService(E,'123','secret','bot-token',dist)
            async with TestClient(TestServer(s.application())) as c:
                self.assertEqual((await c.get('/api/state')).status,401)
                self.assertEqual((await c.post('/api/token',json={'code':'33','instance_id':'test'})).status,403)
                async def login(code):
                    response=await c.post('/api/token',json={'code':code,'instance_id':'test'});self.assertEqual(response.status,200);return {'Authorization':'Bearer '+(await response.json())['session']}
                a=await login('11'); b=await login('22');
                r=await c.post('/api/action',headers=a,json={'action':'create','revision':None,'kind':'tic_tac_toe'});self.assertEqual(r.status,200);rev=(await r.json())['game']['revision']
                r=await c.post('/api/action',headers=b,json={'action':'join','revision':rev});self.assertEqual(r.status,200);rev=(await r.json())['game']['revision']
                await asyncio.sleep(.26)
                r=await c.post('/api/action',headers=a,json={'action':'begin','revision':rev});self.assertEqual(r.status,200);rev=(await r.json())['game']['revision']
                r=await c.get('/api/state',headers=b);self.assertEqual((await r.json())['game']['revision'],rev)
                self.assertEqual((await c.get('/.env')).status,404)

if __name__=='__main__':unittest.main(verbosity=2)
