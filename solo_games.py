"""Private, server-authoritative single-player games for CALAMITY Arcade."""
from __future__ import annotations

from dataclasses import dataclass, field
import copy
import itertools
import random
import re
import time
from collections import Counter, deque
from functools import lru_cache

import extra_solo

RNG = random.SystemRandom()
REVISIONS = itertools.count(1)
RULES = {
    'word_guess': ('Word Guess', 'Guess a five-letter word in six attempts. Green = correct place, gold = wrong place, grey = absent.'),
    'sudoku': ('Sudoku', 'Fill the grid with 1–9, without repeating a digit in any row, column or 3×3 box. Fixed clues cannot be changed.'),
    'minesweeper': ('Minesweeper', 'Reveal all safe squares on a 9×9 board with 10 mines. Your first reveal is safe. Flag suspected mines.'),
    'tiles_2048': ('2048', 'Slide tiles in four directions. Equal tiles merge once per move. Reach 2048 before the board fills.'),
    'sliding': ('15 Puzzle', 'Slide numbered tiles into the empty space. Arrange 1–15 in order with the blank at the bottom right.'),
    'lights_out': ('Lights Out', 'Toggle a light and its orthogonal neighbours. Switch all 25 lights off.'),
    'peg_solitaire': ('Peg Solitaire', 'Jump one peg over another into an empty hole, removing the jumped peg. Finish with just one peg.'),
    'tic_ai': ('Tic-tac-toe vs CALAMITY', 'You are X. CALAMITY uses minimax and plays optimally. Try to force a draw.'),
    'code_breaker': ('Code Breaker', 'Guess a four-digit code using digits 1–6, with repetitions allowed. You have 12 attempts.'),
    'hangman_solo': ('Hangman Solo', 'Guess letters or the complete hidden English word. You can make six mistakes.'),
}
RULES.update(extra_solo.RULES)
WORDS = tuple('''apple angle arena arrow atlas beach beast black blade blame blast blend blind block bloom board brain brave bread brick bride bring broad brown brush cabin cable candy carry catch chain chair chalk charm chase check chest chief clean clear clock close cloud coast coral couch crane cream creek crown dance delta depth dream dress drift drill drive eagle earth ebony elbow ember entry event faith fairy feast fence field flame flash fleet flesh float floor flour fluid focus force forge frame fresh front frost fruit ghost giant glass globe grace grade grain grape grass green grief grind grove guard guest guide habit happy heart honey horse hotel house human ideal image ivory jelly jewel joint joker judge juice knife known label laser later layer learn lemon level light lilac limit linen liver local lodge logic lunar magic major maple march match medal melon metal meter might minor model money month motor mount mouse music nerve night noble north novel nurse ocean olive opera orbit organ other otter paint panel paper party patch peach pearl pedal phase piano piece pilot pinch pitch place plain plane plant plate plaza point polar power press price pride prime print prize pulse queen quick quiet quilt quite radio raise rally ranch range raven reach relay ridge rifle river roast robot rocky rogue rotor round route royal ruler salad scale scarf scene scent scope score scout sense shade shaft shape share shark sharp sheep sheet shell shift shine shore short sight siren skill slate sleep slice slope small smart smile smoke snake solar solid solve sound south space spare spark spear speed spice spill spine split sport spray squad staff stage stain stair stake stamp stand stare stark start state steam steel steep stick still stock stone store storm story stove style sugar suite sunny super sweep sweet swift sword table taste teach tempo thank theme thick thing think thorn three tiger timer title toast today token tooth torch total touch tower trace track trade trail train trait trash tread trend trial tribe trick troop trout trunk trust truth tulip tutor twist ultra under union unity upper urban usage usher value vault verse video viral virus visit vital vivid vocal voice water wheat wheel where which white whole widow width winds witch woman world worry worth would wrist write yacht yeast young zebra'''.split())
# Only five-letter ASCII words are eligible; no external dictionary is required.
WORDS = tuple(sorted({w for w in WORDS if re.fullmatch('[a-z]{5}', w)}))
SUDOKU_CLUES = '530070000600195000098000060800060003400803001700020006060000280000419005000080079'
SUDOKU_SOLUTION = '534678912672195348198342567859761423426853791713924856961537284287419635345286179'
LINES = ((0,1,2),(3,4,5),(6,7,8),(0,3,6),(1,4,7),(2,5,8),(0,4,8),(2,4,6))
PEG_HOLES = {i for i in range(49) if 2 <= i//7 <= 4 or 2 <= i%7 <= 4}

@dataclass
class SoloGame:
    kind: str
    board: list = field(default_factory=list)
    secret: object = None
    extra: dict = field(default_factory=dict)
    history: list = field(default_factory=list)
    moves: int = 0
    score: int = 0
    phase: str = 'playing'
    message: str = ''
    revision: int = field(default_factory=lambda: next(REVISIONS))
    touched: float = field(default_factory=time.monotonic)


def catalog(engine):
    items = [dict(id=k,title=v[0],rules=v[1],category='Solo puzzle') for k,v in RULES.items()]
    for k in sorted(engine.GAME_RACE_TYPES, key=lambda x:engine.GAME_RULES[x][0].casefold()):
        items.append(dict(id='practice:'+k,title=engine.GAME_RULES[k][0]+' · Solo',rules='Five practice questions. One point for each correct answer; no opponent or time limit.',category='Crypto practice' if k in engine.GAME_CRYPTO_TYPES else 'Quiz practice'))
    return items


def neighbours(i, n, diagonal=False):
    r,c = divmod(i,n)
    return [rr*n+cc for rr in range(max(0,r-1),min(n,r+2)) for cc in range(max(0,c-1),min(n,c+2)) if (rr,cc)!=(r,c) and (diagonal or abs(rr-r)+abs(cc-c)==1)]


def sudoku_puzzle():
    # The base puzzle has a unique solution. Digit/row/column permutations and
    # transposition preserve uniqueness; no costly unbounded generator required.
    digits = list('123456789'); RNG.shuffle(digits)
    trans = str.maketrans('123456789',''.join(digits))
    def order():
        groups=list(range(3)); RNG.shuffle(groups)
        return [3*g+j for g in groups for j in RNG.sample(range(3),3)]
    rows,cols=order(),order(); transpose=RNG.choice((False,True))
    indices=[(c*9+r if transpose else r*9+c) for r in rows for c in cols]
    return [int(SUDOKU_CLUES.translate(trans)[i]) for i in indices], [int(SUDOKU_SOLUTION.translate(trans)[i]) for i in indices]


def spawn(board):
    spaces=[i for i,x in enumerate(board) if not x]
    if spaces: board[RNG.choice(spaces)] = 2 if RNG.random()<.9 else 4


def merge_line(line):
    values=[v for v in line if v]; result=[]; score=0
    while values:
        v=values.pop(0)
        if values and values[0]==v:
            values.pop(0); v*=2; score+=v
        result.append(v)
    return result+[0]*(4-len(result)),score


def slide(board, direction):
    out=list(board); score=0
    for i in range(4):
        indices=[i*4+j for j in range(4)] if direction in ('left','right') else [j*4+i for j in range(4)]
        if direction in ('right','down'): indices.reverse()
        line,points=merge_line([board[j] for j in indices]); score+=points
        for j,v in zip(indices,line): out[j]=v
    return out,score


def toggle(board,i):
    for j in [i]+neighbours(i,5): board[j]=1-board[j]


def ttt_winner(board):
    return next((board[a] for a,b,c in LINES if board[a]!='' and board[a]==board[b]==board[c]), None)


@lru_cache(maxsize=20000)
def minimax(board, turn):
    winner=ttt_winner(board)
    if winner: return 1 if winner=='O' else -1
    if '' not in board: return 0
    scores=[]
    for i,v in enumerate(board):
        if not v:
            b=list(board);b[i]=turn
            scores.append(minimax(tuple(b),'X' if turn=='O' else 'O'))
    return max(scores) if turn=='O' else min(scores)


def word_feedback(secret, guess):
    result=['absent']*5; remaining=Counter()
    for i,(a,b) in enumerate(zip(secret,guess)):
        if a==b: result[i]='correct'
        else: remaining[a]+=1
    for i,b in enumerate(guess):
        if result[i]!='correct' and remaining[b]:
            result[i]='present'; remaining[b]-=1
    return result


def finish(g, won, msg):
    g.phase='won' if won else 'lost';g.message=msg


def new_game(kind, engine, uid):
    if kind not in RULES and not (kind.startswith('practice:') and kind[9:] in engine.GAME_RACE_TYPES):
        raise ValueError('Unknown single-player game.')
    g=SoloGame(kind)
    if kind=='word_guess':g.secret=RNG.choice(WORDS)
    elif kind=='sudoku':
        g.board,g.secret=sudoku_puzzle();g.extra['fixed']=[i for i,v in enumerate(g.board) if v]
    elif kind=='minesweeper':
        g.board=['?']*81;g.secret=None;g.extra['flags']=set();g.extra['revealed']=set()
    elif kind=='tiles_2048':g.board=[0]*16;spawn(g.board);spawn(g.board)
    elif kind=='sliding':
        g.board=list(range(1,16))+[0];blank=15;prev=-1
        for _ in range(100):
            j=RNG.choice([x for x in neighbours(blank,4) if x!=prev]);g.board[blank],g.board[j]=g.board[j],g.board[blank];prev,blank=blank,j
        if g.board==list(range(1,16))+[0]:g.board[15],g.board[14]=g.board[14],g.board[15]
    elif kind=='lights_out':
        g.board=[0]*25
        for i in RNG.sample(range(25),12):toggle(g.board,i)
        if not any(g.board):toggle(g.board,12)
    elif kind=='peg_solitaire':g.board=[1 if i in PEG_HOLES and i!=24 else 0 if i in PEG_HOLES else -1 for i in range(49)]
    elif kind=='tic_ai':g.board=['']*9
    elif kind=='code_breaker':g.secret=''.join(str(RNG.randint(1,6)) for _ in range(4))
    elif kind=='hangman_solo':g.secret=RNG.choice(engine.GAME_WORDS);g.extra={'guessed':set(),'wrong':0,'words':set()}
    elif kind in extra_solo.RULES:extra_solo.init(g)
    else:
        race=engine.ChatGame(kind[9:],uid,[uid],rounds=5,phase='playing');race.scores={uid:0};engine.game_new_round(race);g.secret=race
    return g


def index(value, n):
    if type(value) is not int or not 0<=value<n: raise ValueError('Choose a valid square.')
    return value


def peg_moves(board):
    for i,v in enumerate(board):
        if v!=1:continue
        r,c=divmod(i,7)
        for dr,dc in ((1,0),(-1,0),(0,1),(0,-1)):
            rr,cc=r+2*dr,c+2*dc
            if 0<=rr<7 and 0<=cc<7:
                j=rr*7+cc;k=(r+dr)*7+c+dc
                if board[k]==1 and board[j]==0:yield i,j,k


def move(g, data, engine, uid):
    """Copy first: invalid inputs never partially mutate saved state."""
    if g.phase!='playing':raise ValueError('This game has ended. Start a new game.')
    g=copy.deepcopy(g);kind=g.kind;act=data.get('move');value=data.get('value')
    if not isinstance(act,str):raise ValueError('Choose a move.')
    g.message=''
    if kind in ('word_guess','code_breaker','hangman_solo') or kind.startswith('practice:'):
        if act!='guess' or not isinstance(value,str) or not 1<=len(value.strip())<=100:raise ValueError('Enter an answer.')
        value=value.strip().lower()
        if kind=='word_guess':
            if not re.fullmatch('[a-z]{5}',value):raise ValueError('Enter exactly five English letters.')
            if any(row['word']==value for row in g.history):raise ValueError('You already tried that word.')
            g.history.append({'word':value,'feedback':word_feedback(g.secret,value)})
            if value==g.secret:finish(g,True,'Correct! You found the word.')
            elif len(g.history)==6:finish(g,False,'Out of attempts. The word was '+g.secret.upper()+'.')
        elif kind=='code_breaker':
            if not re.fullmatch('[1-6]{4}',value):raise ValueError('Enter four digits from 1 to 6.')
            if any(row['code']==value for row in g.history):raise ValueError('That code has already been tried.')
            exact=sum(a==b for a,b in zip(g.secret,value));partial=sum((Counter(g.secret)&Counter(value)).values())-exact
            g.history.append({'code':value,'exact':exact,'misplaced':partial})
            if exact==4:finish(g,True,'Code broken!')
            elif len(g.history)==12:finish(g,False,'The code was '+g.secret+'.')
        elif kind=='hangman_solo':
            if not re.fullmatch('[a-z]+',value):raise ValueError('Enter a letter or English word.')
            guessed=g.extra['guessed'];words=g.extra['words']
            if value in guessed or value in words:raise ValueError('Already guessed.')
            if len(value)==1:guessed.add(value)
            else:words.add(value)
            if value==g.secret or all(c in guessed for c in g.secret):finish(g,True,'The word was '+g.secret.upper()+'.')
            elif len(value)>1 or value not in g.secret:
                g.extra['wrong']+=1
                if g.extra['wrong']>=6:finish(g,False,'The word was '+g.secret.upper()+'.')
                else:g.message='Incorrect guess.'
        else:
            race=g.secret;event,_=engine.game_apply_move(race,uid,value,expected_revision=race.revision)
            g.score=race.scores[uid];g.message=re.sub(r'<@!?\d+>','You',event).replace('**','').replace('`','')
            if race.phase=='finished':finish(g,g.score==race.rounds,g.message+f' Practice complete: {g.score}/{race.rounds}.')
    elif kind=='sudoku':
        if act!='set':raise ValueError('Select a digit and a square.')
        i=index(data.get('index'),81);v=index(value,10)
        if i in g.extra['fixed']:raise ValueError('That is a fixed clue.')
        if g.board[i]==v:raise ValueError('That square already has this value.')
        g.board[i]=v
        if g.board==g.secret:finish(g,True,'Sudoku solved!')
    elif kind=='minesweeper':
        i=index(value,81);flags=g.extra['flags'];revealed=g.extra['revealed']
        if act=='flag':
            if i in revealed:raise ValueError('That square is already revealed.')
            if i in flags:flags.remove(i)
            elif len(flags)<10:flags.add(i)
            else:raise ValueError('All ten flags are used.')
        elif act=='reveal':
            if i in flags or i in revealed:raise ValueError('Unflag this square or choose a new square.')
            if g.secret is None:
                safe={i,*neighbours(i,9,True)};g.secret=set(RNG.sample(sorted(set(range(81))-safe),10))
            if i in g.secret:finish(g,False,'You hit a mine.');g.extra['hit']=i
            else:
                todo=deque([i]);seen={i}
                while todo:
                    j=todo.popleft()
                    if j in flags or j in g.secret:continue
                    revealed.add(j);ns=neighbours(j,9,True);n=sum(k in g.secret for k in ns);g.board[j]=str(n)
                    if not n:
                        for k in ns:
                            if k not in seen:seen.add(k);todo.append(k)
                if len(revealed)==71:finish(g,True,'All safe squares revealed!')
        else:raise ValueError('Choose reveal or flag.')
    elif kind=='tiles_2048':
        if act!='slide' or value not in ('left','right','up','down'):raise ValueError('Choose a direction.')
        b,points=slide(g.board,value)
        if b==g.board:raise ValueError('No tiles can move in that direction.')
        g.board=b;g.score+=points;spawn(g.board)
        if max(g.board)>=2048:finish(g,True,'2048 reached!')
        elif not any(slide(g.board,d)[0]!=g.board for d in ('left','right','up','down')):finish(g,False,'No legal moves left.')
    elif kind=='sliding':
        if act!='tile':raise ValueError('Choose a tile adjacent to the empty space.')
        i=index(value,16);blank=g.board.index(0)
        if i not in neighbours(blank,4):raise ValueError('Only adjacent tiles can slide.')
        g.board[i],g.board[blank]=g.board[blank],g.board[i]
        if g.board==list(range(1,16))+[0]:finish(g,True,'Puzzle solved!')
    elif kind=='lights_out':
        if act!='tile':raise ValueError('Choose a light.')
        toggle(g.board,index(value,25))
        if not any(g.board):finish(g,True,'All lights are off!')
    elif kind=='peg_solitaire':
        if act!='jump' or not isinstance(value,list) or len(value)!=2:raise ValueError('Select a peg and its destination.')
        a,b=(index(i,49) for i in value);jump=next((k for i,j,k in peg_moves(g.board) if (i,j)==(a,b)),None)
        if jump is None:raise ValueError('That jump is not legal.')
        g.board[a]=g.board[jump]=0;g.board[b]=1
        if g.board.count(1)==1:finish(g,True,'Only one peg remains!')
        elif not any(peg_moves(g.board)):finish(g,False,f'No moves remain. {g.board.count(1)} pegs left.')
    elif kind=='tic_ai':
        if act!='tile':raise ValueError('Choose an empty square.')
        i=index(value,9)
        if g.board[i]:raise ValueError('That square is occupied.')
        g.board[i]='X'
        if ttt_winner(g.board)=='X':finish(g,True,'You win!')
        elif '' not in g.board:g.phase='draw';g.message='Draw!'
        else:
            choices=[]
            for i,v in enumerate(g.board):
                if not v:
                    b=list(g.board);b[i]='O';choices.append((minimax(tuple(b),'X'),i))
            best=max(s for s,i in choices);g.board[RNG.choice([i for s,i in choices if s==best])]='O'
            if ttt_winner(g.board)=='O':finish(g,False,'CALAMITY wins.')
            elif '' not in g.board:g.phase='draw';g.message='Draw!'
    elif kind in extra_solo.RULES:extra_solo.move(g,act,value)
    else:raise ValueError('Unknown game.')
    g.moves+=1;g.revision=next(REVISIONS);g.touched=time.monotonic()
    return g


def snapshot(g, engine):
    """Explicit public fields only. Hidden answers never appear before completion."""
    if g is None:return None
    kind=g.kind
    title,rules=RULES.get(kind,('', ''))
    result=dict(kind=kind,title=title,rules=rules,revision=g.revision,phase=g.phase,moves=g.moves,score=g.score,message=g.message,board=list(g.board),history=copy.deepcopy(g.history))
    if kind=='sudoku':
        result['fixed']=g.extra['fixed'];conflicts=set()
        for i,v in enumerate(g.board):
            if not v:continue
            r,c=divmod(i,9)
            for j,w in enumerate(g.board):
                if i!=j and w==v and (r==j//9 or c==j%9 or (r//3,c//3)==(j//27,j%9//3)):conflicts.update((i,j))
        result['conflicts']=sorted(conflicts)
    elif kind=='minesweeper':
        for i in g.extra['flags']:result['board'][i]='F'
        if g.phase!='playing' and g.secret:
            for i in g.secret:result['board'][i]='*'
        result['flags']=len(g.extra['flags']);result['safe']=len(g.extra['revealed'])
    elif kind=='hangman_solo':
        result['masked']=' '.join(c.upper() if c in g.extra['guessed'] or g.phase!='playing' else '_' for c in g.secret);result['wrong']=g.extra['wrong'];result['guessed']=sorted(g.extra['guessed'])
    elif kind.startswith('practice:'):
        race=g.secret;result.update(title=engine.GAME_RULES[race.kind][0]+' · Solo',rules='Five questions. One point per correct answer.',round=race.round_no,rounds=race.rounds,prompt=race.prompt.replace('`','').replace('**','') if g.phase=='playing' else '',choices=list(race.answer_options) if g.phase=='playing' else [])
    if kind in extra_solo.RULES:extra_solo.public(g,result)
    return result
