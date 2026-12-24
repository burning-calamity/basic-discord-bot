"""Offline solo regression tests: python test_solo_games.py"""
import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from aiohttp.test_utils import TestClient,TestServer
from test_activity import E,MockService
from activity_backend import ActivityService,Room
import solo_games as s

class SoloTests(unittest.TestCase):
    def make(self,kind):return s.new_game(kind,E,11)
    def move(self,g,act,value,**kw):return s.move(g,{'move':act,'value':value,**kw},E,11)
    def test_all_catalog(self):
        ids=[item['id'] for item in s.catalog(E)]
        self.assertEqual(len(ids),len(set(ids)))
        for kind in ids:
            with self.subTest(kind=kind):
                g=self.make(kind);snap=s.snapshot(g,E);self.assertEqual(snap['phase'],'playing');self.assertNotIn('secret',snap);json.dumps(snap)
                if kind.startswith('practice:'):
                    for _ in range(5):g=self.move(g,'guess',g.secret.secret)
                    self.assertEqual(g.score,5);self.assertEqual(g.phase,'won')
    def test_word_feedback_repeats(self):
        self.assertEqual(s.word_feedback('apple','allee'),['correct','present','absent','absent','correct'])
        g=self.make('word_guess');g.secret='apple';g=self.move(g,'guess','apple');self.assertEqual(g.phase,'won')
    def test_sudoku(self):
        for _ in range(20):
            g=self.make('sudoku');answer=g.secret[:]
            for i in range(9):
                self.assertEqual(set(answer[9*i:9*i+9]),set(range(1,10)));self.assertEqual(set(answer[i::9]),set(range(1,10)))
            for r in range(0,9,3):
                for c in range(0,9,3):self.assertEqual({answer[(r+y)*9+c+x] for y in range(3) for x in range(3)},set(range(1,10)))
            self.assertTrue(all(g.board[i]==answer[i] for i in g.extra['fixed']))
            with self.assertRaises(ValueError):self.move(g,'set',1,index=g.extra['fixed'][0])
            for i in range(81):
                if not g.board[i]:g=self.move(g,'set',answer[i],index=i)
            self.assertEqual(g.phase,'won')
    def test_mines(self):
        for i in range(81):
            g=self.move(self.make('minesweeper'),'reveal',i);self.assertNotIn(i,g.secret);self.assertEqual(len(g.secret),10);self.assertEqual(g.board[i],'0');self.assertNotIn('*',s.snapshot(g,E)['board'])
            for j in range(81):
                if j not in g.secret and j not in g.extra['revealed']:g=self.move(g,'reveal',j)
            self.assertEqual(g.phase,'won')
    def test_2048(self):
        self.assertEqual(s.merge_line([2,2,2,2]),([4,4,0,0],8));self.assertEqual(s.merge_line([2,2,4,0]),([4,4,0,0],4));self.assertEqual(s.merge_line([2,0,2,4]),([4,4,0,0],4))
        g=self.make('tiles_2048');g.board=[1024,1024,0,0]+[0]*12;g=self.move(g,'slide','left');self.assertEqual(g.phase,'won');self.assertEqual(g.score,2048)
    def test_sliding(self):
        for _ in range(100):
            g=self.make('sliding');tiles=[v for v in g.board if v];inversions=sum(a>b for i,a in enumerate(tiles) for b in tiles[i+1:]);self.assertEqual((inversions+4-g.board.index(0)//4)%2,1)
        g.board=list(range(1,15))+[0,15];g=self.move(g,'tile',15);self.assertEqual(g.phase,'won')
    def test_lights(self):
        g=self.make('lights_out');g.board=[0]*25;s.toggle(g.board,12);g=self.move(g,'tile',12);self.assertEqual(g.phase,'won')
    def test_peg(self):
        g=self.make('peg_solitaire');self.assertEqual(g.board.count(1),32);a,b,k=next(s.peg_moves(g.board));g=self.move(g,'jump',[a,b]);self.assertEqual(g.board.count(1),31);self.assertEqual((g.board[a],g.board[b],g.board[k]),(0,1,0))
    def test_tic_ai(self):
        # All first moves are non-losing for optimal O. Test every legal X branch
        # against all equally optimal O replies, rather than a single lucky run.
        def visit(board):
            if s.ttt_winner(board) or '' not in board:
                self.assertNotEqual(s.ttt_winner(board),'X');return
            for i,v in enumerate(board):
                if v:continue
                b=list(board);b[i]='X';self.assertNotEqual(s.ttt_winner(b),'X')
                if '' not in b:continue
                options=[]
                for j,w in enumerate(b):
                    if not w:
                        c=b[:];c[j]='O';options.append((s.minimax(tuple(c),'X'),c))
                best=max(x[0] for x in options)
                for score,c in options:
                    if score==best:visit(c)
        visit(['']*9)
    def test_code_and_hangman(self):
        g=self.make('code_breaker');g.secret='1122';g=self.move(g,'guess','1211');self.assertEqual(g.history[0]['exact'],1);self.assertEqual(g.history[0]['misplaced'],2);g=self.move(g,'guess','1122');self.assertEqual(g.phase,'won')
        g=self.make('hangman_solo');g.secret='apple';g=self.move(g,'guess','p');self.assertEqual(s.snapshot(g,E)['masked'],'_ P P _ _');g=self.move(g,'guess','apple');self.assertEqual(g.phase,'won')
    def test_room_isolation(self):
        service=ActivityService(E,'123','secret','token',Path('.'));room=Room('test',None,{11,22})
        service.solo_transition(room,11,{'action':'create','kind':'word_guess','revision':None});first=room.solo_games[11];first.secret='zebra';self.assertIsNone(service.snapshot(room,22)['solo']);self.assertIsNone(service.snapshot(room,11)['game']);self.assertNotIn(first.secret, json.dumps(service.snapshot(room,11)['solo']).lower())
        service.solo_transition(room,22,{'action':'create','kind':'sudoku','revision':None});self.assertIs(room.solo_games[11],first)
        with self.assertRaises(ValueError):service.solo_transition(room,11,{'action':'end','revision':room.solo_games[22].revision})
        with self.assertRaises(ValueError):service.solo_transition(room,11,{'action':'move','revision':first.revision,'move':'guess','value':'12'})
        self.assertIs(room.solo_games[11],first)
        service.solo_transition(room,11,{'action':'create','kind':'word_guess','revision':first.revision});self.assertNotEqual(first.revision,room.solo_games[11].revision)
        with self.assertRaises(ValueError):service.solo_transition(room,11,{'action':'end','revision':first.revision})

class SoloHTTPTests(unittest.IsolatedAsyncioTestCase):
    async def test_private_api(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'assets').mkdir();(p/'index.html').write_text('test');service=MockService(E,'123','secret','token',p)
            async with TestClient(TestServer(service.application())) as c:
                self.assertEqual((await c.post('/api/solo',json={'action':'create','kind':'sudoku'})).status,401)
                async def login(uid):
                    response=await c.post('/api/token',json={'code':str(uid),'instance_id':'test'});self.assertEqual(response.status,200);data=await response.json();self.assertEqual(len(data['solo_catalog']),len(s.catalog(E)));return {'Authorization':'Bearer '+data['session']}
                a=await login(11);b=await login(22)
                response=await c.post('/api/solo',headers=a,json={'action':'create','kind':'word_guess','revision':None,'user_id':'22'});self.assertEqual(response.status,200);rev=(await response.json())['solo']['revision']
                self.assertIsNone((await (await c.get('/api/state',headers=b)).json())['solo'])
                await asyncio.sleep(.26)
                response=await c.post('/api/solo',headers=b,json={'action':'end','revision':rev});self.assertEqual(response.status,400)
                response=await c.post('/api/solo',headers=a,json={'action':'move','move':'guess','value':service.rooms['test'].solo_games[11].secret,'revision':rev});self.assertEqual(response.status,200);self.assertEqual((await response.json())['solo']['phase'],'won')

if __name__=='__main__':unittest.main(verbosity=2)
