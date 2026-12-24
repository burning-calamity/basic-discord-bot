# CALAMITY Arcade — Discord Activity

This package adds a native embedded Discord Activity to the existing CALAMITY bot. All 50 existing multiplayer game engines are reused, with 54 additional single-player modes (22 standalone games and 32 practice variants). The Activity is a separate graphical interface, not a series of slash-command messages. Its games are independent of existing `/game` chat games.

## 1. Keep the existing bot configuration

Stop the old bot. Extract the ZIP **into the existing bot folder** (or copy your existing `.env`, `bot.db`, sound files, `mp3shortcuts` and optional dictionaries into this new folder). The package does not contain your secrets or database. Keep `activity_backend.py`, `activity_build.py`, `solo_games.py`, `extra_solo.py` and the `activity` directory beside `discord_bot_full.py`.

You need Python 3.12 or your existing working Python environment, Node.js LTS (20+), and a publicly accessible HTTPS endpoint. The bundled build script uses npm. Do not start the old bot and the new bot simultaneously.

If needed, install the Python requirements with:

```bat
python -m pip install -r requirements.txt
```

If your bot already runs with discord.py 2.7.1, aiohttp and the existing dependencies, you can leave your Python environment as-is. The new web server uses aiohttp, already required by discord.py.

## 2. Build the web frontend (one time)

Install Node.js LTS from https://nodejs.org/ if needed, reopen CMD, and run from the bot folder:

```bat
build_activity.cmd
```

Or manually:

```bat
cd activity
npm install
npm run build
cd ..
```

The build must create `activity/dist/index.html`, `activity/dist/assets/` and `activity/dist/build-info.json`. The launcher and server now verify the source hashes in the build manifest; if you extract a new release without rebuilding, they display an actionable error instead of serving stale JavaScript. The package contains source code rather than a prebuilt SDK bundle. Do not expose a Vite development server or the entire bot folder to the internet. Only the built frontend and specific game API routes are served by the Python backend.

## 3. Configure the existing CALAMITY application

Open https://discord.com/developers/applications and select CALAMITY, not a new app.

* Installation: keep both **User Install** and **Guild Install** enabled. User Install should have `applications.commands`; Guild Install should have `bot` and `applications.commands`.
* OAuth2: add the redirect URI `https://127.0.0.1`. Save changes. This is the placeholder recommended in Discord's Activity tutorial; the SDK handles the actual authorization flow.
* OAuth2: copy the **Client Secret**. This is not your bot token. Add the lines below to your existing `.env`. Never send the client secret or token to anyone. The public application ID is obtained from the logged-in bot automatically.

```env
ENABLE_ACTIVITY=1
DISCORD_CLIENT_SECRET=PASTE_YOUR_CLIENT_SECRET_HERE
ACTIVITY_PORT=3000
```

Keep your existing `DISCORD_TOKEN`, `BOT_DEV_IDS`, and other variables. Do not replace `.env` with this example. Do not change the Interactions Endpoint URL: the bot continues using the Gateway for ordinary commands.

## 4. Start the server and make it reachable

Run:

```bat
python discord_bot_full.py
```

The console should show `Activity server ready at http://127.0.0.1:3000`. If frontend/secret/port setup is missing, the normal bot continues running and logs the Activity failure. You can check the local web server at http://127.0.0.1:3000/health — it should return `{"status":"ok"}`. Opening the main web page outside Discord is not a playable Activity, because Discord's SDK handshake requires its client.

In another CMD window, install/run Cloudflare Tunnel (`cloudflared`), or use an equivalent HTTPS reverse proxy. See https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/ for installing cloudflared.

```bat
cloudflared tunnel --url http://127.0.0.1:3000
```

Copy the public hostname printed by the tunnel (e.g. `your-random-name.trycloudflare.com`). A temporary tunnel hostname changes when the tunnel restarts. For long-term use, configure a stable HTTPS hostname and review the service's hosting limits.

## Upgrade an already configured Activity

1. Stop the bot and tunnel (Ctrl+C in the launcher).
2. Extract this ZIP over your existing bot directory. Keep your real `.env`, `bot.db`, `mp3shortcuts` folder and any sound files. The archive contains no real credentials or database.
3. Run `build_activity.cmd` again to rebuild the frontend with the current game library and reliability fixes. The new build manifest detects outdated frontend files.
4. Run `start_calamity.cmd` (included) to start the bot and Quick Tunnel. Update the Discord URL mapping with the new tunnel hostname if it changed.
5. Close and reopen the Activity in Discord. Select **Single Player**. You can play without anyone else joining. Switching back to Multiplayer leaves your solo puzzle intact until it expires.

### Expanded solo library

- Word Guess: six attempts with duplicate-letter-aware colour feedback. Uses a bundled solution list; accepts any five ASCII letters as a guess, not a full dictionary validation.
- Sudoku: unique-solution 9×9 puzzle variants generated through symmetry-preserving permutations of a fixed base puzzle, with fixed clues and conflict highlights.
- Minesweeper: 9×9, ten mines, safe first reveal, flag mode and automatic zero-region reveal.
- 2048: four-direction tile sliding and merging, score and 2048 win condition.
- 15 Puzzle: solvable random boards created through legal moves.
- Lights Out: solvable 5×5 light-toggle puzzles.
- Peg Solitaire: classic 33-hole cross board; finish with one peg.
- Tic-tac-toe vs CALAMITY: optimal minimax opponent; a draw is possible, a win against perfect play is not.
- Code Breaker: four digits, duplicate-aware feedback, 12 attempts.
- Hangman Solo: hidden English word and six mistakes allowed.
- Nonogram: randomly generated 5×5 pictures with verified unique solutions and fill/empty controls.
- Maze Escape: randomly generated 11×11 mazes with guaranteed paths to the exit.
- Memory Match: eight hidden pairs with attempts tracked.
- Sequence Memory: memorize increasingly long sequences, up to ten symbols.
- Tower of Hanoi: five disks, three pegs; minimum 31 moves.
- Flood Fill: five colours on an 8×8 board; 30-move limit.
- Nim vs CALAMITY: optimal normal-play strategy against three heaps.
- Connect Four vs CALAMITY: computer opponent with immediate win/threat detection and centre preference (not perfect play).
- Eight Queens: place eight non-attacking queens.
- Sokoban: a small solvable three-crate warehouse with rotated and reflected layouts.
- Reversi vs CALAMITY: heuristic opponent, legal-move indicators and automatic passes (not perfect play).
- Knight's Tour: visit every square of a 5×5 board from a corner.
- 32 solo practice modes reuse the multiplayer quiz and race engines, including all 19 cryptography challenges, with five questions per run and no timer.

Solo sessions are private to the verified Discord user within the Activity instance, not shared with the other players. The server validates each move and never sends hidden solutions before they are needed. One private game per user per instance can coexist with the shared multiplayer lobby. Sessions are held in memory: they reset on bot restart and expire after 20 minutes without a move. The existing `/game` slash-command games are unchanged; these additional solo games are played in the Activity. No new Python or npm dependencies are required.

## 5. Enable and launch the Activity

Back in the Developer Portal, go to **Activities → URL Mappings** and set:

| Prefix | Target |
|---|---|
| `/` | Your public tunnel hostname, without `https://` |

Then go to **Activities → Settings**, enable Activities and save. This creates Discord's default Entry Point command (Launch). Restart CALAMITY so its activity-aware command sync preserves the Entry Point and enables the guild/user and private-channel contexts. The script intentionally configures the entry point with Discord's automatic launcher (handler 2).

In Discord, make sure CALAMITY is authorized via **Add to My Apps**. Open a DM with a friend or a group DM. Use the App Launcher, search CALAMITY, and launch the Activity, or run `/game activity` in that conversation. Your friend joins the **same instance** via Discord's Activity join interface. Select a game, create a lobby, ask the friend to press **Join lobby**, then press **Begin game**. Each game supports the same player limits as the original slash-command game.

The Activity uses Discord's own launch and join mechanism; you do not need to join a voice call or install CALAMITY into a guild for a private DM Activity. If you are testing an undistributed Activity, grant your friend the appropriate testing access under **App Testers** if Discord requires it. Public App Directory visibility and the exact Play/Launch card presentation require the relevant Discord discovery, metadata, assets and eligibility settings. This package cannot configure your Developer Portal or publish the app on your behalf.

## Included features

- Searchable game catalog for all 50 existing games; categories for board/party games, quizzes/races, and cryptography.
- Clickable boards for Tic-tac-toe, Connect Four, Gomoku, Reversi, Hex, Memory and Checkers. Checkers coordinates are added to the move field, allowing full capture chains. Other games use their original move syntax through a text field or choice buttons.
- Host-managed lobbies, rematches, joining/leaving, scores, and the same original game rules.
- Shared state refreshes about every 1.6 seconds. Each Discord Activity instance has its own game. Incorrect answers, locked RPS choices, unmatched Memory cards and opponents' Battleship ships are not sent to other players.
- Discord OAuth2 identity and server-side verification against the application's Activity Instance API. The frontend receives only an opaque game-session credential plus the user OAuth access token needed for SDK authentication; the bot token and client secret stay server-side.
- Revision validation, rollback on invalid moves, room/session caps, inactivity expiry, input validation, and no open static file sharing outside the compiled frontend.
- Existing global/server `game_commands` and maintenance settings also apply to Activity gameplay. The Activity does not share the slash-command `/response` modes; it has its own shared board/private result interface.

## Troubleshooting

* **Activity server is not running:** run the build script, check `.env`, inspect the startup console, and make sure port 3000 is available.
* **App doesn't appear in launcher:** ensure Activities is enabled, URL mapping saved, both install contexts enabled, user install authorized, and restart the bot. If in development, enable Discord Developer Mode and use the test account/access settings.
* **Can't verify session:** open the app inside Discord, confirm the tunnel is reachable, check the client secret belongs to the same CALAMITY app, and verify your account has access to that Activity. The backend denies unverified participants instead of allowing room-ID guessing.
* **50240 / entry point sync:** use this package's `discord_bot_full.py`, which preserves the primary Entry Point. Do not run older bot files after enabling Activities. If Discord refuses the schema, inspect the logged HTTP error and check both installation contexts.
* **A friend disconnected:** the host can remove disconnected lobby participants; an existing player can claim host ownership if the original host has left the Discord Activity. Active players can leave/forfeit, and the host can close the game. Rooms and games are in memory; they reset on bot restart, and stale games expire after 20 minutes. Session credentials expire after an hour; reconnect to renew.
* **Tunnel address changed:** update the URL Mapping to the new hostname. Keep both CMD windows running when using a temporary tunnel.

## Tests and limitations

Run `python test_activity.py`, `python test_solo_games.py`, `python test_extra_solo.py` and `python test_reliability.py` for the offline Python regression tests (42 tests total). Run `node test_activity_frontend.mjs` for four additional frontend lifecycle tests with mocked DOM and network. Alternatively, if pytest is installed, `python -m pytest -q` runs all the Python tests. The solo suites cover all 54 modes, private state isolation, stale revisions, complete practice runs, game logic and mocked HTTP authentication. These extract the actual pure Python game-engine definitions from the bot file and test them plus the web API with mocked Discord identity/instance responses. Tests cover 50 game initializations, full rounds in every race, the original game engine self-test, private state, stale revisions, access rejection, rollback, and independent rooms.

The Python source compiles and the JavaScript syntax passes Node's parser. The actual npm/Vite frontend build was not run in this environment because its dependencies were not available. The optional Chromium smoke test could not open the local HTTP server due to environment browser restrictions. The JavaScript lifecycle tests use mocked DOM/network, not an actual Discord browser session. Real OAuth exchange, entry-point synchronization, Discord embedded clients, and live multiplayer over Discord's proxy still require your local build and testing. This is a ready-to-configure source package, not an already published Discord Activity. No changes were made to Discord's servers or your account.

Official documentation:
- https://docs.discord.com/developers/activities/building-an-activity
- https://docs.discord.com/developers/activities/development-guides/multiplayer-experience
- https://docs.discord.com/developers/activities/development-guides/user-actions

## Reliability update — 104-game edition

- A validated, actively used session now renews its one-hour inactivity expiry. Leaving the Activity, replacing a session, or failing the membership check still invalidates access.
- A slow older roster request cannot overwrite a more recent membership result. Invalid Discord location/participant payloads fail closed, and transient roster failures have a per-room retry delay.
- Stale polling or action responses from previous connections are ignored. Polling retries back off during outages, move inputs are cleared when the turn or round changes, and stale private feedback is cleared when the board updates.
- A fresh verified snapshot is required before displaying game controls on reconnect.
- The build records source hashes. Both the launcher and the Activity backend reject a missing or outdated build. The launcher checks an instance-specific health response before exposing the local port through Cloudflare.
- Global command synchronization retains the existing Activity Entry Point even when Activity hosting is disabled, preserves its configured permissions/contexts, and reports invalid registration payloads instead of silently accepting stale commands.

All 50 multiplayer and 54 solo modes are retained. The Python suite and mocked JavaScript lifecycle tests passed in this environment. A live Discord login, real OAuth exchange, npm build and Cloudflare connection remain to be tested on your PC. Progress remains in memory and resets when the process restarts.
