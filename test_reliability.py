"""Regression tests for Activity authorization, network failure, build integrity."""
import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from activity_backend import ActivityService, Room, Session, SESSION_TTL, ROOM_TTL
from activity_build import verify_build, SOURCES
from test_activity import E, MockService


class ReliabilityHTTP(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dist = Path(self.tmp.name)
        (self.dist / 'assets').mkdir()
        (self.dist / 'index.html').write_text('test')
        self.service = MockService(E, '123', 'secret', 'token', self.dist)
        self.client = TestClient(TestServer(self.service.application()))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)

    async def login(self, uid):
        response = await self.client.post('/api/token', json={'code':str(uid),'instance_id':'test'})
        self.assertEqual(response.status, 200, await response.text())
        key = (await response.json())['session']
        return key, {'Authorization':'Bearer '+key}

    async def test_sliding_expiry_and_replaced_session(self):
        key, headers = await self.login(11)
        self.service.sessions[key].expires = time.monotonic() + 10
        self.assertEqual((await self.client.get('/api/state',headers=headers)).status,200)
        self.assertGreater(self.service.sessions[key].expires-time.monotonic(), SESSION_TTL-2)
        new_key,new_headers=await self.login(11)
        self.assertNotEqual(key,new_key)
        self.assertEqual((await self.client.get('/api/state',headers=headers)).status,401)
        self.assertEqual((await self.client.get('/api/state',headers=new_headers)).status,200)

    async def test_older_roster_cannot_overwrite_newer_roster(self):
        entered, release = asyncio.Event(), asyncio.Event()
        calls=0
        async def instance_data(instance):
            nonlocal calls
            calls+=1
            if calls==1:
                entered.set(); await release.wait(); return {11,22},None
            return {22},None
        self.service.instance_data=instance_data
        old=asyncio.create_task(self.client.post('/api/token',json={'code':'11','instance_id':'test'}))
        await asyncio.wait_for(entered.wait(),2)
        try:
            _,headers=await self.login(22)
        finally:
            release.set()
        self.assertEqual((await old).status,403)
        self.assertEqual(self.service.rooms['test'].members,{22})
        self.assertEqual((await self.client.get('/api/state',headers=headers)).status,200)

    async def test_roster_failure_backoff(self):
        _,a=await self.login(11); _,b=await self.login(22)
        self.service.rooms['test'].checked=0
        calls=0
        async def failure(instance):
            nonlocal calls
            calls+=1
            raise web.HTTPServiceUnavailable(reason='temporary')
        self.service.instance_data=failure
        self.assertEqual((await self.client.get('/api/state',headers=a)).status,503)
        self.assertEqual((await self.client.get('/api/state',headers=b)).status,503)
        self.assertEqual(calls,1)
        self.assertIsNone(self.service.rooms['test'].game)

    async def test_expired_during_verification(self):
        key,headers=await self.login(11)
        async def expire(guild):self.service.sessions[key].expires=time.monotonic()-1
        self.service.check_settings=expire
        r=await self.client.post('/api/action',headers=headers,json={'action':'create','kind':'tic_tac_toe','revision':None})
        self.assertEqual(r.status,401)
        self.assertIsNone(self.service.rooms['test'].game)

    async def test_prune_removes_orphaned_sessions_immediately(self):
        key,_=await self.login(11)
        self.service.rooms['test'].touched=time.monotonic()-ROOM_TTL-1
        self.service.prune()
        self.assertNotIn('test',self.service.rooms)
        self.assertNotIn(key,self.service.sessions)

    async def test_invalid_discord_rosters(self):
        for location,users in [({'kind':'gc'},['11']),({'kind':'pc','guild_id':'22'},['11']),({'kind':'pc'},None),({'kind':'pc'},['not an id']),({'kind':'pc'},[True])]:
            with self.subTest(location=location,users=users):
                async def response(*args,**kwargs):return {'application_id':'123','instance_id':'test','location':location,'users':users}
                with patch.object(self.service,'discord_json',response):
                    with self.assertRaises(web.HTTPServiceUnavailable):await self.service.instance_data('test')

    async def test_boolean_revision_rejected(self):
        room=Room('test',None,{11,22})
        self.service.transition(room,11,{'action':'create','kind':'tic_tac_toe','revision':None})
        room.game.phase='finished';room.game.revision=1
        with self.assertRaises(ValueError):
            self.service.transition(room,11,{'action':'create','kind':'nim','revision':True})

    async def test_health_launch_id_and_no_cache(self):
        with patch.dict(os.environ,{'CALAMITY_LAUNCH_ID':'a'*32}):
            r=await self.client.get('/health')
            self.assertEqual(await r.json(),{'status':'ok'})
            self.assertEqual(r.headers.get('X-Calamity-Launch-ID'),'a'*32)
            self.assertEqual(r.headers.get('Cache-Control'),'no-store')


class BuildTests(unittest.TestCase):
    def test_build_integrity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dist=root/'dist';(dist/'assets').mkdir(parents=True)
            for name in SOURCES: (root/name).write_text(name,encoding='utf-8')
            (dist/'index.html').write_text('test');(dist/'assets'/'index.js').write_text('test')
            with self.assertRaises(RuntimeError):verify_build(root)
            (dist/'build-info.json').write_text(json.dumps({n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in SOURCES}))
            verify_build(root)
            (root/'main.js').write_text('updated')
            with self.assertRaises(RuntimeError):verify_build(root)

    @unittest.skipUnless(shutil.which('node'),'Node not installed')
    def test_node_stamp_matches_python(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dist=root/'dist';(dist/'assets').mkdir(parents=True)
            for n in SOURCES:shutil.copyfile(Path(__file__).parent/'activity'/n,root/n)
            (dist/'index.html').write_text('test');(dist/'assets'/'index.js').write_text('test')
            subprocess.run(['node',str(root/'build-stamp.mjs')],check=True,timeout=10)
            verify_build(root)

if __name__=='__main__':unittest.main(verbosity=2)
