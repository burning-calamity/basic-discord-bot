"""Offline regression tests for the twelve new games."""
import json
import unittest
from collections import deque
from test_activity import E
import solo_games as s
import extra_solo as x

class ExtraTests(unittest.TestCase):
    def new(self,k):return s.new_game(k,E,11)
    def move(self,g,act,v=None):return s.move(g,{'move':act,'value':v},E,11)
    def test_catalog(self):
        self.assertEqual(len(s.catalog(E)),54)
        for k in x.RULES:
            g=self.new(k);snap=s.snapshot(g,E);json.dumps(snap);self.assertNotIn('secret',snap)
            rev=g.revision
            with self.assertRaises(ValueError):self.move(g,'invalid')
            self.assertEqual(g.revision,rev)
    def test_nonogram(self):
        for _ in range(25):
            g=self.new('nonogram');self.assertEqual(x.count_nonogram(g.extra['rows'],g.extra['cols']),1)
            for i,v in enumerate(g.secret):
                if v:g=self.move(g,'fill',i)
            self.assertEqual(g.phase,'won')
    def test_maze(self):
        for _ in range(20):
            g=self.new('maze');q=deque([(g.extra['position'],[])]);seen={g.extra['position']}
            while q:
                i,path=q.popleft()
                if i==g.extra['exit']:break
                for d,(dr,dc) in x.DIRECTIONS.items():
                    j=x.step(i,dr,dc,11)
                    if j is not None and g.board[j]!='#' and j not in seen:seen.add(j);q.append((j,path+[d]))
            else:self.fail('Unreachable maze exit')
            for d in path:g=self.move(g,'direction',d)
            self.assertEqual(g.phase,'won')
    def test_memory(self):
        g=self.new('memory_solo');self.assertEqual(s.snapshot(g,E)['board'],['?']*16)
        a=0;b=next(i for i,v in enumerate(g.secret) if v!=g.secret[a]);g=self.move(g,'tile',a);g=self.move(g,'tile',b)
        self.assertEqual(sum(v!='?' for v in s.snapshot(g,E)['board']),2)
        for symbol in 'ABCDEFGH':
            for i,v in enumerate(g.secret):
                if v==symbol:g=self.move(g,'tile',i)
        self.assertEqual(g.phase,'won');self.assertEqual(g.score,8)
    def test_simon(self):
        g=self.new('simon')
        for length in range(3,11):
            seq=s.snapshot(g,E)['sequence'];self.assertEqual(len(seq),length)
            g=self.move(g,'ready');self.assertEqual(s.snapshot(g,E)['sequence'],[])
            for i in seq:g=self.move(g,'tile',i)
        self.assertEqual(g.phase,'won');self.assertEqual(g.score,10)
        g=self.move(self.new('simon'),'ready');g=self.move(g,'tile',(g.secret[0]+1)%4);self.assertEqual(g.phase,'lost')
    def test_hanoi(self):
        def path(n,a,b,c):
            if n:yield from path(n-1,a,c,b);yield [a,b];yield from path(n-1,c,b,a)
        g=self.new('hanoi')
        for v in path(5,0,2,1):g=self.move(g,'transfer',v)
        self.assertEqual(g.phase,'won');self.assertEqual(g.moves,31)
    def test_flood(self):
        for _ in range(40):
            g=self.new('flood')
            while g.phase=='playing':
                def score(c):
                    b=g.board[:]
                    for i in x.region(b,8):b[i]=c
                    return len(x.region(b,8))
                best=max((c for c in range(5) if c!=g.board[0]),key=score);g=self.move(g,'colour',best)
            self.assertEqual(g.phase,'won')
    def test_nim(self):
        g=self.new('nim_ai');g.board=[1,0,0];g=self.move(g,'take',[0,1]);self.assertEqual(g.phase,'won')
        g=self.new('nim_ai');g=self.move(g,'take',[0,1]);self.assertEqual(g.board[0]^g.board[1]^g.board[2],0)
    def test_connect(self):
        g=self.new('connect_ai');g.board[35:38]=['X']*3;g=self.move(g,'column',3);self.assertEqual(g.phase,'won')
        g=self.new('connect_ai');g.board[35:38]=['O']*3;g=self.move(g,'column',6);self.assertEqual(g.phase,'lost')
        g=self.new('connect_ai');g.board[35:38]=['X']*3;g=self.move(g,'column',6);self.assertEqual(g.board[38],'O')
    def test_queens(self):
        g=self.new('queens');g=self.move(g,'tile',0)
        with self.assertRaises(ValueError):self.move(g,'tile',9)
        for r,c in enumerate([4,7,5,2,6,1,3],1):g=self.move(g,'tile',r*8+c)
        self.assertEqual(g.phase,'won')
    def test_sokoban(self):
        # Solve the exact generated board by BFS (including rotations/reflections).
        for _ in range(10):
            g=self.new('sokoban');start=(g.extra['position'],frozenset(g.extra['boxes']));goals=g.extra['goals'];q=deque([(start,[])]);seen={start}
            while q:
                (p,boxes),path=q.popleft()
                if boxes==goals:break
                for d,(dr,dc) in x.DIRECTIONS.items():
                    j=x.step(p,dr,dc,7)
                    if j is None or g.board[j]=='#':continue
                    new=boxes
                    if j in boxes:
                        t=x.step(j,dr,dc,7)
                        if t is None or g.board[t]=='#' or t in boxes:continue
                        new=(boxes-{j})|{t}
                    state=(j,frozenset(new))
                    if state not in seen:seen.add(state);q.append((state,path+[d]))
            else:self.fail('Unsolvable warehouse')
            for d in path:g=self.move(g,'direction',d)
            self.assertEqual(g.phase,'won')
    def test_reversi(self):
        for _ in range(5):
            g=self.new('reversi_ai');self.assertEqual(set(x.rev_legal(g.board,'X')),{19,26,37,44})
            while g.phase=='playing':
                legal=x.rev_legal(g.board,'X');self.assertTrue(legal);g=self.move(g,'tile',next(iter(legal)))
            self.assertFalse(x.rev_legal(g.board,'X'));self.assertFalse(x.rev_legal(g.board,'O'))
    def test_knight(self):
        def search(path):
            if len(path)==25:return path
            options=[j for j in x.knight_moves(path[-1]) if j not in path]
            for j in sorted(options,key=lambda i:sum(k not in path for k in x.knight_moves(i))):
                found=search(path+[j])
                if found:return found
        path=search([0]);self.assertIsNotNone(path);g=self.new('knight_tour')
        for i in path[1:]:g=self.move(g,'tile',i)
        self.assertEqual(g.phase,'won')

if __name__=='__main__':unittest.main(verbosity=2)
