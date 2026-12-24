"""Additional private Activity puzzles. No network or third-party dependencies."""
from collections import deque
from itertools import product
import random

RNG = random.SystemRandom()
RULES = {
    'nonogram': ('Nonogram', 'Use the row and column clues to reveal the 5×5 picture. Fill squares or mark them empty.'),
    'maze': ('Maze Escape', 'Navigate from S to E. Walls block movement.'),
    'memory_solo': ('Memory Match', 'Find all eight matching pairs in a shuffled 4×4 board.'),
    'simon': ('Sequence Memory', 'Study each sequence, hide it, then repeat it. Reach length ten.'),
    'hanoi': ('Tower of Hanoi', 'Move five disks from the left peg to the right. Never place a larger disk on a smaller one.'),
    'flood': ('Flood Fill', 'Change the colour of the top-left region until the entire 8×8 board matches. You have 30 moves.'),
    'nim_ai': ('Nim vs CALAMITY', 'Remove any positive number of stones from one heap. Whoever takes the last stone wins. The bot uses optimal strategy.'),
    'connect_ai': ('Connect Four vs CALAMITY', 'Drop your X pieces into columns. Connect four in a row before the computer.'),
    'queens': ('Eight Queens', 'Place eight queens on an 8×8 chessboard without sharing a row, column or diagonal.'),
    'sokoban': ('Sokoban', 'Push all three crates onto goals. You cannot pull crates or push two at once.'),
    'reversi_ai': ('Reversi vs CALAMITY', 'Play X. Flank opposing pieces to capture them. Finish with more pieces than the computer.'),
    'knight_tour': ("Knight's Tour", 'Visit all 25 squares of a 5×5 board exactly once using chess knight moves.'),
}
DIRECTIONS={'up':(-1,0),'down':(1,0),'left':(0,-1),'right':(0,1)}

def idx(value,n):
    if type(value) is not int or not 0<=value<n: raise ValueError('Choose a valid square.')
    return value

def step(i,dr,dc,n):
    r,c=divmod(i,n);r+=dr;c+=dc
    return r*n+c if 0<=r<n and 0<=c<n else None

def around(i,n):
    return [j for dr,dc in DIRECTIONS.values() if (j:=step(i,dr,dc,n)) is not None]

def end(g,won,message):
    g.phase='won' if won else 'lost';g.message=message

def require(action,expected):
    if action!=expected:raise ValueError('Choose a valid move.')

def clues(line):
    runs=[];n=0
    for v in [*line,0]:
        if v==1:n+=1
        elif n:runs.append(n);n=0
    return runs

PATTERNS=list(product((0,1),repeat=5))
def count_nonogram(rows,cols):
    row_options=[[p for p in PATTERNS if clues(p)==c] for c in rows]
    column_options=[[p for p in PATTERNS if clues(p)==c] for c in cols]
    count=0
    def visit(prefix,opts):
        nonlocal count
        if count>=2:return
        if len(prefix)==5:count+=1;return
        r=len(prefix)
        for p in row_options[r]:
            new=[[x for x in opts[c] if x[r]==p[c]] for c in range(5)]
            if all(new):visit(prefix+[p],new)
    visit([],column_options);return count

def nonogram():
    for _ in range(60):
        b=[RNG.randrange(2) for _ in range(25)]
        rows=[clues(b[r*5:r*5+5]) for r in range(5)];cols=[clues(b[c::5]) for c in range(5)]
        if 8<=sum(b)<=19 and count_nonogram(rows,cols)==1:return b,rows,cols
    # Deterministic uniquely solvable cross fallback.
    b=[int(r==2 or c==2) for r in range(5) for c in range(5)]
    return b,[clues(b[r*5:r*5+5]) for r in range(5)],[clues(b[c::5]) for c in range(5)]

def maze_board():
    n=11;b=['#']*(n*n);start=n+1;b[start]='.';stack=[start]
    while stack:
        i=stack[-1];opts=[]
        for dr,dc in DIRECTIONS.values():
            j=step(i,2*dr,2*dc,n)
            if j is not None and b[j]=='#':opts.append((j,step(i,dr,dc,n)))
        if not opts:stack.pop();continue
        j,k=RNG.choice(opts);b[j]=b[k]='.';stack.append(j)
    return b,start,9*n+9

def region(b,n):
    visited={0};todo=[0]
    while todo:
        i=todo.pop()
        for j in around(i,n):
            if j not in visited and b[j]==b[0]:visited.add(j);todo.append(j)
    return visited

def c4_drop(b,col,p):
    if not 0<=col<7:return None
    for r in range(5,-1,-1):
        i=r*7+col
        if b[i]=='.':
            out=b[:];out[i]=p;return out
    return None

def c4_win(b,p):
    for r in range(6):
        for c in range(7):
            for dr,dc in ((0,1),(1,0),(1,1),(1,-1)):
                if 0<=r+3*dr<6 and 0<=c+3*dc<7 and all(b[(r+k*dr)*7+c+k*dc]==p for k in range(4)):return True
    return False

def c4_bot(b):
    opts=[(c,c4_drop(b,c,'O')) for c in range(7) if b[c]=='.']
    wins=[x for c,x in opts if c4_win(x,'O')]
    if wins:return RNG.choice(wins)
    def score(item):
        c,x=item; threats=sum(c4_win(y,'X') for j in range(7) if (y:=c4_drop(x,j,'X')) is not None)
        return (-threats,-abs(c-3))
    best=max(map(score,opts));return RNG.choice([x for c,x in opts if score((c,x))==best])

REV_DIRS=[(r,c) for r in (-1,0,1) for c in (-1,0,1) if r or c]
def rev_flips(b,i,p):
    if b[i]!='.':return []
    other='O' if p=='X' else 'X';out=[]
    for dr,dc in REV_DIRS:
        j=step(i,dr,dc,8);line=[]
        while j is not None and b[j]==other:line.append(j);j=step(j,dr,dc,8)
        if line and j is not None and b[j]==p:out.extend(line)
    return out

def rev_legal(b,p):return {i:f for i in range(64) if (f:=rev_flips(b,i,p))}

def rev_apply(b,i,p,f):
    for j in [i,*f]:b[j]=p

def rev_finish(g):
    a,b=g.board.count('X'),g.board.count('O');g.score=a
    if a==b:g.phase='draw';g.message=f'Draw: {a}–{b}.'
    else:end(g,a>b,f'Final score: {a}–{b}. '+('You win!' if a>b else 'CALAMITY wins.'))

def rev_bot_turn(g):
    # The opponent can take consecutive turns when the player must pass.
    while True:
        opts=rev_legal(g.board,'O')
        if opts:
            def score(i):
                b=g.board[:];rev_apply(b,i,'O',opts[i]);return (100 if i in (0,7,56,63) else 0)+len(opts[i])-2*len(rev_legal(b,'X'))
            top=max(map(score,opts));i=RNG.choice([i for i in opts if score(i)==top]);rev_apply(g.board,i,'O',opts[i])
        if rev_legal(g.board,'X'):return
        if not rev_legal(g.board,'O'):rev_finish(g);return

def knight_moves(i):return [j for dr,dc in ((1,2),(2,1),(-1,2),(-2,1),(1,-2),(2,-1),(-1,-2),(-2,-1)) if (j:=step(i,dr,dc,5)) is not None]

# A simple hand-built warehouse; every box has a direct push route.
WAREHOUSE=('#######','#.....#','#.BBB.#','#.....#','#.GGG.#','#..P..#','#######')
def warehouse():
    # Start above crates; rotate or reflect to vary the board.
    b=list(''.join(WAREHOUSE));b[b.index('P')]='.';b[10]='P'
    for _ in range(RNG.randrange(4)):b=[b[(6-c)*7+r] for r in range(7) for c in range(7)]
    if RNG.randrange(2):b=[b[r*7+6-c] for r in range(7) for c in range(7)]
    return b

def init(g):
    k=g.kind
    if k=='nonogram':g.secret,rows,cols=nonogram();g.board=[0]*25;g.extra.update(rows=rows,cols=cols)
    elif k=='maze':g.board,p,e=maze_board();g.extra.update(position=p,exit=e,start=p)
    elif k=='memory_solo':g.secret=list('AABBCCDDEEFFGGHH');RNG.shuffle(g.secret);g.board=['?']*16;g.extra.update(open=[],matched=set(),attempts=0)
    elif k=='simon':g.secret=[RNG.randrange(4) for _ in range(3)];g.extra.update(stage='study',progress=0);g.board=[0,1,2,3]
    elif k=='hanoi':g.board=[[5,4,3,2,1],[],[]]
    elif k=='flood':g.board=[RNG.randrange(5) for _ in range(64)]
    elif k=='nim_ai':g.board=[3,4,5]
    elif k=='connect_ai':g.board=['.']*42
    elif k=='queens':g.board=[0]*64
    elif k=='sokoban':
        b=warehouse();g.extra.update(position=b.index('P'),goals={i for i,v in enumerate(b) if v=='G'},boxes={i for i,v in enumerate(b) if v=='B'});g.board=['#' if v=='#' else '.' for v in b]
    elif k=='reversi_ai':g.board=['.']*64;g.board[27]=g.board[36]='O';g.board[28]=g.board[35]='X'
    elif k=='knight_tour':g.board=[0]*25;g.board[0]=1;g.extra['position']=0
    else:raise ValueError('Unknown game.')

def move(g,act,value):
    k=g.kind;b=g.board;e=g.extra
    if k=='nonogram':
        if act not in ('fill','cross'):raise ValueError('Choose fill or mark empty.')
        i=idx(value,25);v=1 if act=='fill' else -1;b[i]=0 if b[i]==v else v
        if [int(x==1) for x in b]==g.secret:end(g,True,'Picture complete!')
    elif k in ('maze','sokoban'):
        require(act,'direction')
        if not isinstance(value,str) or value not in DIRECTIONS:raise ValueError('Choose a direction.')
        n=11 if k=='maze' else 7;dr,dc=DIRECTIONS[value];j=step(e['position'],dr,dc,n)
        if j is None or b[j]=='#':raise ValueError('A wall blocks your path.')
        if k=='sokoban' and j in e['boxes']:
            target=step(j,dr,dc,n)
            if target is None or b[target]=='#' or target in e['boxes']:raise ValueError('That crate cannot be pushed.')
            e['boxes'].remove(j);e['boxes'].add(target)
        e['position']=j
        if k=='maze' and j==e['exit']:end(g,True,'You escaped!')
        if k=='sokoban' and e['boxes']==e['goals']:end(g,True,'All crates are on goals!')
    elif k=='memory_solo':
        require(act,'tile');i=idx(value,16)
        if i in e['matched'] or (len(e['open'])==1 and i in e['open']):raise ValueError('Choose a different hidden card.')
        if len(e['open'])==2:e['open']=[]
        e['open'].append(i)
        if len(e['open'])==2:
            a,c=e['open'];e['attempts']+=1
            if g.secret[a]==g.secret[c]:e['matched'].update((a,c));e['open']=[];g.score=len(e['matched'])//2;g.message='Pair matched!'
            else:g.message='Not a pair. Choose the next card.'
        if len(e['matched'])==16:end(g,True,'All eight pairs matched!')
    elif k=='simon':
        if act=='ready' and e['stage']=='study':e['stage']='recall';e['progress']=0
        elif act=='tile' and e['stage']=='recall':
            i=idx(value,4)
            if i!=g.secret[e['progress']]:end(g,False,'Wrong tile. Sequence ended.')
            else:
                e['progress']+=1
                if e['progress']==len(g.secret):
                    g.score=len(g.secret)
                    if len(g.secret)==10:end(g,True,'Ten tiles remembered!')
                    else:g.secret.append(RNG.randrange(4));e.update(stage='study',progress=0)
        else:raise ValueError('Study the sequence, then press Ready.')
    elif k=='hanoi':
        require(act,'transfer')
        if not isinstance(value,list) or len(value)!=2:raise ValueError('Choose two pegs.')
        a,c=[idx(i,3) for i in value]
        if a==c or not b[a] or (b[c] and b[c][-1]<b[a][-1]):raise ValueError('That disk cannot be moved there.')
        b[c].append(b[a].pop())
        if b[2]==[5,4,3,2,1]:end(g,True,'Tower transferred!')
    elif k=='flood':
        require(act,'colour');c=idx(value,5)
        if c==b[0]:raise ValueError('Choose another colour.')
        for i in region(b,8):b[i]=c
        if len(set(b))==1:end(g,True,'Entire board flooded!')
        elif g.moves+1>=30:end(g,False,'Out of moves.')
    elif k=='nim_ai':
        require(act,'take')
        if not isinstance(value,list) or len(value)!=2:raise ValueError('Choose a heap and quantity.')
        i=idx(value[0],3);n=value[1]
        if type(n) is not int or not 1<=n<=b[i]:raise ValueError('Invalid number of stones.')
        b[i]-=n
        if not any(b):end(g,True,'You took the last stone!');return
        xor=b[0]^b[1]^b[2];opts=[(j,v-(v^xor)) for j,v in enumerate(b) if (v^xor)<v]
        if not opts:opts=[(j,1) for j,v in enumerate(b) if v]
        j,t=RNG.choice(opts);b[j]-=t;g.message=f'CALAMITY removed {t} from heap {j+1}.'
        if not any(b):end(g,False,g.message+' CALAMITY wins.')
    elif k=='connect_ai':
        require(act,'column');c=idx(value,7);out=c4_drop(b,c,'X')
        if out is None:raise ValueError('That column is full.')
        g.board=out
        if c4_win(out,'X'):end(g,True,'Four in a row!')
        elif '.' not in out:g.phase='draw';g.message='Board full. Draw.'
        else:
            g.board=c4_bot(out)
            if c4_win(g.board,'O'):end(g,False,'CALAMITY connects four.')
            elif '.' not in g.board:g.phase='draw';g.message='Board full. Draw.'
    elif k=='queens':
        require(act,'tile');i=idx(value,64)
        if b[i]:b[i]=0
        else:
            r,c=divmod(i,8)
            if any(v and (r==j//8 or c==j%8 or abs(r-j//8)==abs(c-j%8)) for j,v in enumerate(b)):raise ValueError('A queen attacks that square.')
            b[i]=1
        g.score=sum(b)
        if g.score==8:end(g,True,'Eight queens safely placed!')
    elif k=='reversi_ai':
        require(act,'tile');i=idx(value,64);f=rev_flips(b,i,'X')
        if not f:raise ValueError('That move does not capture any pieces.')
        rev_apply(b,i,'X',f);rev_bot_turn(g);g.score=b.count('X')
    elif k=='knight_tour':
        require(act,'tile');i=idx(value,25)
        if b[i] or i not in knight_moves(e['position']):raise ValueError('Choose an unvisited knight-move destination.')
        b[i]=max(b)+1;e['position']=i;g.score=b[i]
        if g.score==25:end(g,True,'Tour complete!')
        elif not any(not b[j] for j in knight_moves(i)):end(g,False,'No legal unvisited squares remain.')
    else:raise ValueError('Unknown game.')

def public(g,result):
    k=g.kind;e=g.extra;b=result['board']
    if k=='nonogram':result.update(rows=e['rows'],cols=e['cols'])
    elif k=='maze':b[e['start']]='S';b[e['exit']]='E';b[e['position']]='P'
    elif k=='memory_solo':
        for i in e['matched']|set(e['open']):b[i]=g.secret[i]
        result.update(matched=sorted(e['matched']),attempts=e['attempts'])
    elif k=='simon':result.update(stage=e['stage'],progress=e['progress'],length=len(g.secret),sequence=list(g.secret) if e['stage']=='study' and g.phase=='playing' else [])
    elif k=='hanoi':result['board']=[x[:] for x in g.board]
    elif k=='flood':result.update(remaining=max(0,30-g.moves),region=sorted(region(g.board,8)))
    elif k=='sokoban':
        for i in e['goals']:b[i]='G'
        for i in e['boxes']:b[i]='B*' if i in e['goals'] else 'B'
        b[e['position']]='P*' if e['position'] in e['goals'] else 'P'
    elif k=='reversi_ai':result.update(legal=sorted(rev_legal(g.board,'X')) if g.phase=='playing' else [],opponent=g.board.count('O'))
    elif k=='knight_tour':result.update(position=e['position'],legal=[i for i in knight_moves(e['position']) if not g.board[i]] if g.phase=='playing' else [])
