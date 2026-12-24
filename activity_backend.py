"""Server-authoritative CALAMITY Activity. Uses the bot's existing game engines.
Only the built frontend is served; never the bot directory or .env.
"""
from __future__ import annotations

import asyncio
import copy
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

import aiohttp
from aiohttp import web
import solo_games as solo

LOG = logging.getLogger("calamity.activity")
API = "https://discord.com/api/v10"
MAX_ROOMS = 256
MAX_SESSIONS = 2048
SESSION_TTL = 3600
ROOM_TTL = 1800
ROSTER_TTL = 15


@dataclass
class Room:
    instance: str
    guild: int | None
    members: set[int] = field(default_factory=set)
    names: dict[int, str] = field(default_factory=dict)
    game: object | None = None
    event: str = ""
    checked: float = 0
    roster_retry_at: float = 0
    touched: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    solo_games: dict[int, solo.SoloGame] = field(default_factory=dict)


@dataclass
class Session:
    uid: int
    instance: str
    expires: float
    last_action: float = 0
    last_poll: float = 0
    key: str = ""


class ActivityService:
    def __init__(self, engine, app_id: str, secret: str, token: str, dist: Path):
        self.engine = engine
        self.app_id = str(app_id)
        self.secret = secret
        self.token = token
        self.dist = dist
        self.rooms: dict[str, Room] = {}
        self.sessions: dict[str, Session] = {}
        self.http = None
        self.runner = None
        self.auth_slots = asyncio.Semaphore(8)
        self.auth_times: list[float] = []
        self.cleanup_task = None
        self.catalog = [dict(id=k, title=r[0], capacity=r[1], rules=r[2], category="Cryptography" if k in engine.GAME_CRYPTO_TYPES else "Quiz & race" if k in engine.GAME_RACE_TYPES else "Board & party") for k,r in engine.GAME_RULES.items()]

    @web.middleware
    async def errors(self, req, handler):
        try:
            response = await handler(req)
        except web.HTTPException as exc:
            response = web.json_response({"error": exc.reason}, status=exc.status)
        except ValueError as exc:
            response = web.json_response({"error": str(exc)[:400]}, status=400)
        except (aiohttp.ClientError, asyncio.TimeoutError):
            response = web.json_response({"error": "Discord is temporarily unreachable. Try again."}, status=503)
        except Exception:
            LOG.exception("Activity request failed (%s)", req.path)
            response = web.json_response({"error": "Activity request failed. Try again."}, status=500)
        if req.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response

    def application(self):
        app = web.Application(client_max_size=16*1024, middlewares=[self.errors])
        app.router.add_get('/', self.index)
        app.router.add_get('/api/config', self.config)
        app.router.add_post('/api/token', self.authenticate)
        app.router.add_get('/api/state', self.state)
        app.router.add_post('/api/action', self.action)
        app.router.add_post('/api/solo', self.solo_action)
        app.router.add_get('/health', self.health)
        app.router.add_static('/assets/', self.dist / 'assets', follow_symlinks=False)
        return app

    async def start(self, port: int):
        from activity_build import verify_build
        verify_build(self.dist.parent)
        self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12), trust_env=False)
        try:
            self.runner = web.AppRunner(self.application(), access_log=None)
            await self.runner.setup()
            await web.TCPSite(self.runner, '127.0.0.1', port).start()
            self.cleanup_task = asyncio.create_task(self.cleanup_loop())
        except BaseException:
            await self.close()
            raise
        LOG.info('Activity server ready at http://127.0.0.1:%s', port)

    async def close(self):
        if self.cleanup_task:
            self.cleanup_task.cancel()
            await asyncio.gather(self.cleanup_task, return_exceptions=True)
            self.cleanup_task = None
        if self.runner:
            await self.runner.cleanup()
            self.runner = None
        if self.http:
            await self.http.close()
            self.http = None
        self.sessions.clear(); self.rooms.clear()

    async def cleanup_loop(self):
        while True:
            await asyncio.sleep(30)
            self.prune()

    def prune(self):
        now = time.monotonic()
        for k, room in list(self.rooms.items()):
            if now-room.touched > ROOM_TTL and not room.lock.locked():
                self.rooms.pop(k, None)
        for k, s in list(self.sessions.items()):
            if s.expires <= now or s.instance not in self.rooms:
                self.sessions.pop(k, None)

    async def health(self, req):
        response = web.json_response({"status":"ok"}, headers={"Cache-Control": "no-store"})
        launch_id = os.getenv("CALAMITY_LAUNCH_ID", "")
        if re.fullmatch(r"[a-f0-9]{32}", launch_id):
            response.headers["X-Calamity-Launch-ID"] = launch_id
        return response

    async def index(self, req):
        return web.FileResponse(self.dist / 'index.html', headers={'Cache-Control':'no-cache'})

    async def config(self, req):
        return web.json_response({'client_id': self.app_id})

    async def body(self, req):
        try:
            data = await req.json()
        except (ValueError, TypeError):
            raise web.HTTPBadRequest(reason='Invalid JSON.')
        if not isinstance(data, dict):
            raise web.HTTPBadRequest(reason='Expected a JSON object.')
        return data

    async def discord_json(self, method, path, *, headers=None, data=None):
        async with self.http.request(method, API+path, headers=headers, data=data, allow_redirects=False) as response:
            if response.status == 429 or response.status >= 500:
                raise web.HTTPServiceUnavailable(reason='Discord is busy or unavailable. Try again shortly.')
            if response.status != 200:
                raise web.HTTPForbidden(reason='Discord could not verify this Activity session. Relaunch the Activity.')
            return await response.json()

    async def instance_data(self, instance):
        result = await self.discord_json('GET', f'/applications/{self.app_id}/activity-instances/{quote(instance,safe="")}', headers={'Authorization': 'Bot '+self.token})
        if not isinstance(result,dict) or str(result.get('application_id')) != self.app_id or result.get('instance_id') != instance:
            raise web.HTTPForbidden(reason='Activity instance could not be verified.')
        location = result.get('location') or {}
        if not isinstance(location,dict) or location.get('kind') not in ('pc', 'gc'):
            raise web.HTTPForbidden(reason='Unknown Activity location.')
        users = result.get('users')
        guild = location.get('guild_id')
        def snowflake(value):
            return type(value) in (str, int) and re.fullmatch(r'[0-9]{1,20}', str(value)) and 0 < int(value) < 2**64
        if not isinstance(users, list) or not all(snowflake(x) for x in users):
            raise web.HTTPServiceUnavailable(reason='Discord returned an invalid participant list.')
        if location['kind'] == 'gc' and not snowflake(guild):
            raise web.HTTPServiceUnavailable(reason='Discord returned an invalid server location.')
        if location['kind'] == 'pc' and guild is not None:
            raise web.HTTPServiceUnavailable(reason='Discord returned an inconsistent private location.')
        return {int(x) for x in users}, int(guild) if guild is not None else None

    async def check_settings(self, guild):
        e=self.engine
        if await e.get_global_setting('maintenance') or not await e.get_global_setting('game_commands'):
            raise web.HTTPForbidden(reason='Games are temporarily disabled.')
        if guild is not None and (not await e.get_server_setting(guild,'enabled') or not await e.get_server_setting(guild,'game_commands')):
            raise web.HTTPForbidden(reason='Games are disabled in this server.')

    async def authenticate(self, req):
        data = await self.body(req)
        code, instance = data.get('code'), data.get('instance_id')
        if not isinstance(code,str) or not 1<=len(code)<=512 or not isinstance(instance,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,250}',instance):
            raise web.HTTPBadRequest(reason='Invalid authorization or Activity instance.')
        self.prune()
        now=time.monotonic()
        self.auth_times=[x for x in self.auth_times if now-x<60]
        if len(self.auth_times)>=120 or self.auth_slots.locked():
            raise web.HTTPTooManyRequests(reason='Too many sign-in attempts. Try again later.')
        self.auth_times.append(now)
        async with self.auth_slots:
            token = await self.discord_json('POST','/oauth2/token',data={'client_id':self.app_id,'client_secret':self.secret,'grant_type':'authorization_code','code':code})
            access=token.get('access_token')
            if not isinstance(access,str) or not access:
                raise web.HTTPForbidden(reason='Discord authorization failed.')
            user=await self.discord_json('GET','/users/@me',headers={'Authorization':'Bearer '+access})
            uid=int(user['id'])
            roster_started=time.monotonic()
            members,guild=await self.instance_data(instance)
            if uid not in members:
                raise web.HTTPForbidden(reason='Join this Activity in Discord before signing in.')
            await self.check_settings(guild)
        room=self.rooms.get(instance)
        if room is None:
            if len(self.rooms)>=MAX_ROOMS:
                raise web.HTTPServiceUnavailable(reason='Too many active rooms.')
            room=Room(instance,guild)
            self.rooms[instance]=room
        async with room.lock:
            if self.rooms.get(instance) is not room or room.guild != guild:
                raise web.HTTPForbidden(reason='Activity location changed. Reconnect.')
            # A concurrent auth/poll may have obtained a more recent roster.
            if roster_started >= room.checked:
                room.members=members; room.checked=roster_started; room.roster_retry_at=0
            if uid not in room.members:
                raise web.HTTPForbidden(reason='You are no longer in this Activity. Rejoin it.')
            room.touched=time.monotonic()
            room.names[uid]=str(user.get('global_name') or user.get('username') or 'Player')[:80]
            # Replace previous sessions of this account in this instance.
            for k,s in list(self.sessions.items()):
                if s.uid==uid and s.instance==instance:
                    del self.sessions[k]
            if len(self.sessions)>=MAX_SESSIONS:
                raise web.HTTPServiceUnavailable(reason='Too many active sessions.')
            session=secrets.token_urlsafe(32)
            self.sessions[session]=Session(uid,instance,time.monotonic()+SESSION_TTL,key=session)
        # The OAuth token is returned only to this client for the SDK authenticate
        # call. The game uses an independent opaque token and never stores OAuth tokens.
        return web.json_response({'access_token':access,'session':session,'user_id':str(uid),'catalog':self.catalog,'solo_catalog':solo.catalog(self.engine)})

    def get_session(self, req):
        header=req.headers.get('Authorization','')
        key=header[7:] if header.startswith('Bearer ') else ''
        s=self.sessions.get(key) if len(key)<128 else None
        if s is None or s.expires<=time.monotonic() or s.instance not in self.rooms:
            raise web.HTTPUnauthorized(reason='Session expired. Reconnect to the Activity.')
        return s,self.rooms[s.instance]

    def session_live(self, s, room):
        return (self.sessions.get(s.key) is s and s.expires > time.monotonic()
                and self.rooms.get(s.instance) is room)

    async def verify(self, s, room):
        now=time.monotonic()
        if not self.session_live(s,room):
            raise web.HTTPUnauthorized(reason='Session expired. Reconnect to the Activity.')
        if now-room.checked>=ROSTER_TTL:
            if now < room.roster_retry_at:
                raise web.HTTPServiceUnavailable(reason='Discord is temporarily unavailable. Try again shortly.')
            try:
                members,guild=await self.instance_data(room.instance)
            except (aiohttp.ClientError, asyncio.TimeoutError, web.HTTPServiceUnavailable):
                # Avoid one failing Discord roster request per polling player.
                room.roster_retry_at=time.monotonic()+5
                raise
            if room.guild != guild:
                raise web.HTTPForbidden(reason='Activity location changed. Reconnect.')
            room.members=members; room.checked=now; room.roster_retry_at=0
        if s.uid not in room.members:
            self.sessions.pop(s.key,None)
            raise web.HTTPForbidden(reason='You are no longer in this Activity. Rejoin it.')
        await self.check_settings(room.guild)
        # Never renew a session that expired or was removed while I/O was pending.
        if not self.session_live(s,room):
            raise web.HTTPUnauthorized(reason='Session expired. Reconnect to the Activity.')
        now=time.monotonic()
        s.expires=now+SESSION_TTL
        room.touched=now
        # Only known, current users' names are kept except active game players.
        keep=room.members | (set(room.game.players) if room.game else set())
        room.names={uid:name for uid,name in room.names.items() if uid in keep}
        if room.game and now-room.game.touched>self.engine.GAME_IDLE_SECONDS:
            room.game=None; room.event='Inactive game expired.'
        for uid, game in list(room.solo_games.items()):
            if now-game.touched>self.engine.GAME_IDLE_SECONDS:
                room.solo_games.pop(uid,None)

    def text(self, room, value):
        return re.sub(r'<@!?(\d+)>',lambda m:room.names.get(int(m.group(1)), 'Player '+m.group(1)[-4:]),str(value)).replace('`','').replace('**','')

    def snapshot(self, room, uid):
        e=self.engine; g=room.game
        output={'you':str(uid),'connected':[{'id':str(x),'name':room.names.get(x,'Joining…')} for x in sorted(room.members)],'event':self.text(room,room.event),'game':None,'solo':solo.snapshot(room.solo_games.get(uid),e)}
        if g is None: return output
        # Never serialize the dataclass: it includes secret answers, locked moves,
        # unflipped cards and both Battleship fleets.
        board=None
        if g.kind in {'tic_tac_toe','connect_four','gomoku','reversi','checkers','hex'}:
            board=list(g.board)
        elif g.kind=='memory':
            board=[c if i in g.matched else '?' for i,c in enumerate(g.board)]
        turn_based=g.kind not in e.GAME_RACE_TYPES|{'rock_paper_scissors'}
        info={'kind':g.kind,'title':e.GAME_RULES[g.kind][0],'rules':e.GAME_RULES[g.kind][2], 'capacity':e.GAME_RULES[g.kind][1], 'phase':g.phase,'host':str(g.host),'revision':g.revision,'round':g.round_no,'rounds':g.rounds,'players':[{'id':str(p),'name':room.names.get(p,'Player '+str(p)[-4:]),'score':g.scores.get(p,0),'online':p in room.members} for p in g.players],'turn':str(g.players[g.turn]) if g.phase=='playing' and turn_based else None,'render':self.text(room,e.game_render(g)),'board':board,'choices':list(g.answer_options) if g.phase=='playing' and g.kind in e.GAME_QUIZ_TYPES else [],'can_move':g.phase=='playing' and uid in g.players and (not turn_based or g.players[g.turn]==uid) and uid not in g.attempted and uid not in g.locked,'can_skip':g.phase=='playing' and g.host==uid and g.kind in e.GAME_RACE_TYPES,'result':self.text(room,g.result)}
        if g.kind=='battleship' and uid in g.fleets and g.phase!='lobby':
            info['own_fleet']=self.text(room,e.game_fleet_board(g,uid,own=True))
        output['game']=info
        return output

    def transition(self, room, uid, data):
        """All mutations synchronous; caller holds room.lock. Never trusts a user id in input."""
        e=self.engine; g=room.game; act=data.get('action')
        if not isinstance(act,str): raise ValueError('Choose an action.')
        if act=='create':
            if g is not None and g.phase!='finished': raise ValueError('There is already a game in this room.')
            if g is not None and (type(data.get('revision')) is not int or data['revision']!=g.revision): raise ValueError('Game changed; refresh first.')
            if g is None and data.get('revision') is not None: raise ValueError('Game changed; refresh first.')
            kind=data.get('kind'); rounds=data.get('rounds',5)
            if not isinstance(kind,str) or kind not in e.GAME_RULES or type(rounds) is not int or not 3<=rounds<=10: raise ValueError('Choose a game and 3–10 rounds.')
            room.game=e.ChatGame(kind,uid,[uid],rounds=rounds); room.event='Lobby created. Other players can join.'
            return ''
        if g is None: raise ValueError('Create a lobby first.')
        if type(data.get('revision')) is not int or data['revision']!=g.revision: raise ValueError('The board changed. Wait for the next update and try again.')
        # A detached copy provides rollback even for an engine that raises after mutating.
        g=copy.deepcopy(g); private=''; event=''
        if act=='join':
            if g.phase!='lobby' or uid in g.players or len(g.players)>=e.GAME_RULES[g.kind][1]: raise ValueError('This lobby cannot be joined.')
            g.players.append(uid); event=f'<@{uid}> joined.'
        elif act=='begin':
            if uid!=g.host: raise ValueError('Only the host can start the game.')
            if not set(g.players)<=room.members: raise ValueError('A player is disconnected. Ask them to rejoin or remove them from the lobby.')
            e.game_begin_state(g); event='Game started.'
        elif act=='move':
            value=data.get('value')
            if not isinstance(value,str): raise ValueError('Enter a move.')
            event,is_private=e.game_apply_move(g,uid,value,expected_revision=g.revision)
            if is_private: private=self.text(room,event); event=''
        elif act=='skip':
            if uid!=g.host or g.phase!='playing' or g.kind not in e.GAME_RACE_TYPES: raise ValueError('Only the host can skip a quiz/race round.')
            event='Round skipped. Answer: '+e.game_answer_label(g); e.game_advance_race(g)
        elif act=='leave':
            if uid not in g.players or g.phase=='finished': raise ValueError('You are not in an active game.')
            if g.phase=='playing' and len(g.players)==2:
                other=next(p for p in g.players if p!=uid)
                e.game_finish(g,'Game ended: not enough players.' if g.kind in e.GAME_COOPERATIVE_TYPES else f'<@{other}> wins by forfeit.'); event=f'<@{uid}> left.'
            else:
                old_turn=g.players[g.turn] if g.phase=='playing' else None
                old_index=g.players.index(uid); g.players.remove(uid)
                if not g.players: room.game=None; room.event='Lobby closed.'; return ''
                if g.host==uid: g.host=g.players[0]
                g.scores.pop(uid,None); g.attempted.discard(uid); g.locked.pop(uid,None)
                if g.kind=='pig' and old_turn==uid: g.unbanked=0
                g.turn=g.players.index(old_turn) if old_turn in g.players else old_index%len(g.players)
                event=f'<@{uid}> left.'
                if g.phase=='playing' and g.kind in e.GAME_RACE_TYPES and len(g.attempted)==len(g.players):
                    event+=' Answer: '+e.game_answer_label(g); e.game_advance_race(g)
        elif act=='kick':
            target=data.get('player'); target=int(target) if isinstance(target,str) and target.isdigit() and len(target)<=20 else -1
            e.game_remove_lobby_player(g,uid,target); event=f'<@{target}> removed from lobby.'
        elif act=='claim':
            if g.host in room.members or uid not in g.players or g.phase=='finished': raise ValueError('Host must be disconnected, and you must be a player.')
            g.host=uid; event=f'<@{uid}> is now host.'
        elif act=='end':
            if uid!=g.host: raise ValueError('Only the host can end the game.')
            room.game=None; room.event='Game closed.'; return ''
        elif act=='rematch':
            g=e.game_rematch_state(g,uid); event='Rematch lobby opened.'
        else: raise ValueError('Unknown action.')
        e.game_touch(g); room.game=g
        if event: room.event=event
        return private

    async def state(self, req):
        s,room=self.get_session(req)
        now=time.monotonic()
        if now-s.last_poll<0.7: raise web.HTTPTooManyRequests(reason='Please slow down.')
        s.last_poll=now
        async with room.lock:
            await self.verify(s,room)
            return web.json_response(self.snapshot(room,s.uid))

    async def action(self, req):
        s,room=self.get_session(req); data=await self.body(req)
        now=time.monotonic()
        if now-s.last_action<0.25: raise web.HTTPTooManyRequests(reason='Please slow down.')
        s.last_action=now
        async with room.lock:
            await self.verify(s,room)
            private=self.transition(room,s.uid,data)
            result=self.snapshot(room,s.uid); result['private']=private
            return web.json_response(result)

    def solo_transition(self, room, uid, data):
        g=room.solo_games.get(uid)
        revision=data.get('revision')
        if (g is None and revision is not None) or (g is not None and (type(revision) is not int or revision!=g.revision)):
            raise ValueError('Your puzzle changed. Refresh and try again.')
        act=data.get('action')
        if act=='create':
            kind=data.get('kind')
            if not isinstance(kind,str):raise ValueError('Choose a single-player game.')
            if g is None and len(room.solo_games)>=64:raise ValueError('Too many private games in this Activity.')
            room.solo_games[uid]=solo.new_game(kind,self.engine,uid)
        elif act=='end':
            room.solo_games.pop(uid,None)
        elif act=='move' and g is not None:
            room.solo_games[uid]=solo.move(g,data,self.engine,uid)
        else:raise ValueError('Start a single-player game first.')

    async def solo_action(self,req):
        s,room=self.get_session(req);data=await self.body(req)
        now=time.monotonic()
        if now-s.last_action<0.25:raise web.HTTPTooManyRequests(reason='Please slow down.')
        s.last_action=now
        async with room.lock:
            await self.verify(s,room)
            self.solo_transition(room,s.uid,data)
            return web.json_response(self.snapshot(room,s.uid))
