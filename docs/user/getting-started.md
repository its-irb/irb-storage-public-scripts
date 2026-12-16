# Install and sign in

## Goal

Install the BIFROST app you need and sign in for the first time.

## Before you start

- The **Nexica VPN (Forticlient)** must be switched on. Without it, BIFROST
  cannot reach your IRB account or MinIO.
- Your **IRB username and password**: the same you use to sign in to your IRB
  computer.
- **Windows and Bifrost mount only**: the computer needs a helper program
  called **WinFsp**. It is not bundled inside the app because it installs a
  deep system component, so:
  - the app notices when it is missing and **offers to download and install**
    the latest official version (it asks for administrator permission), or
  - you can install it yourself from `winfsp.dev`.

You do **not** need to install anything else: the other tools BIFROST needs
travel inside the app.

## Install the app

New versions are published as *releases* on GitHub, at
https://github.com/its-irb/irb-storage-public-scripts/releases .

1. Open that page and choose the release marked **Latest**. Do not use the one
   called **Develop: …** and marked **Pre-release**: it is a test version for
   the people who develop BIFROST.
2. Download the file for your computer and the app you need:
   - **Windows**: the file ending in `.zip` (your browser will not warn you
     about it). Unzip it and run the `.exe` inside, which is the installer
     (it is digitally signed). Follow the installer.
   - **macOS**: the file ending in `.dmg`. Open it and drag the app to the
     **Applications** folder.
   - **Cluster (Linux)**: nothing to install. Bifrost transfer opens in your
     browser through Open OnDemand (see [web-mode-ood.md](web-mode-ood.md)).

The app **updates itself**: when you open it and a newer version exists, it
asks if you want to update, and downloads it if you accept. On the cluster
(Open OnDemand) it never asks: there ITS keeps the app up to date for you.

## Sign in

1. Open the app.
2. Type your **IRB username and password**.
3. You go straight to the list of MinIO servers. While you wait, the app asks
   each MinIO server for a temporary **access pass** with your password. You
   do not type anything else and you never have to type any keys. The list
   depends on the app:
   - **Bifrost transfer**: you choose the **MinIO server** that belongs to
     your research group. Then you arrive at the copy screen (see
     [transfer-data.md](transfer-data.md)).
   - **Bifrost mount**: you see one card per server (see
     [mount-buckets.md](mount-buckets.md)). You do not choose a server here.
4. Wait a few seconds, until the servers stop looking faded. While the app is
   getting the access passes, the servers are visible but you cannot choose
   them, click **Continue** or use their buttons. Each server shows
   **Getting credentials...**, and then one of these:
   - **Credentials expire in …** (for example **6d 23h**): that server is
     ready.
   - An orange warning: the app could not get the pass for that server. It
     says why: **password not accepted** (that server did not accept your
     password), **could not connect** (check that the Nexica VPN is on) or
     **unexpected error**. The other servers are not affected, and you can
     still use this one: the app asks for your password again when you use it.

   The app waits at most 10 seconds for each server. When all of them have
   answered, the list switches on.

The access pass lasts **7 days** on your computer. Each time you sign in, the
app gets a new one for every server. On the cluster the pass is shorter, see
"MinIO access pass in Open OnDemand" below.

BIFROST **does not keep your password** after you sign in. In a few steps the
app asks for it again, in a small window: when you renew the access pass of a
server (by hand, or because it is about to run out), when you choose or mount a
server that has no valid pass, when you start a copy or a check whose pass is
about to run out, and when you remount a server in Bifrost mount. The window
says why and what will happen. If you have signed in as a different person, the
passes of the previous person are discarded.

### MinIO access pass in Open OnDemand

In Open OnDemand, your MinIO access pass lasts as long as your session. When
the session ends, the pass stops working, and you get a new one the next time
you sign in. You do not need to renew it.

If you start a very long copy near the end of your session, the copy stops when
the session ends, because the pass ends with it.

## Expected result

After signing in you see the list of MinIO servers (Bifrost transfer, to choose
one, and then the copy screen; Bifrost mount, one card per server), and each
server ends up showing how long its access pass lasts, or an orange warning.

At the top of every screen:

- on the right, **Signed in as** and your username;
- on the left, a button to go back to the previous screen. On the list of
  servers it is **Back to login**, which closes your session and takes you back
  to the sign-in screen (see "Sign out" below).

## Sign out

**Back to login** closes your session: BIFROST forgets your access passes, and
what you had mounted with them is unmounted first, because it could no longer
be read afterwards.

- **Bifrost mount**: if you have servers mounted, a window **Unmount before
  leaving?** lists them and warns that anything open from them (a file, a copy)
  will stop. Click **Unmount and go back** to continue, or **Cancel** to stay.
  If a server cannot be unmounted, you do not leave: a window tells you which
  one. Close what is using it and click **Back to login** again. If a window
  says **Please wait**, BIFROST is still mounting, unmounting or checking a
  server: try again in a moment.
- **Bifrost transfer on the cluster (Open OnDemand)**: if you have NetApp
  shares mounted, the same window asks you to confirm and unmounts them. You
  cannot leave while a copy or a check is running: wait for it to finish or
  cancel it.
- If nothing is mounted, you go back to the sign-in screen straight away.

## Renew your MinIO access pass by hand

The app gets a new access pass for every server each time you sign in, and it
also offers to renew it when it is about to run out (before a long copy or a
check in Bifrost transfer, and when you mount a server in Bifrost mount). If you
keep the app open for several days, or you are about to start a long copy, you
can renew it by hand so it does not run out in the middle.

A label with a key shows how long your access pass lasts, for example
**Credentials expire in 6d 23h** (6 days and 23 hours). In Bifrost transfer
it is on the card of the server, at the top of the copy screen; in Bifrost
mount there is one on each server's card, because each server has its own
pass. It turns red when less than 1 day is left and orange when 3 days or less
are left.

**Before you start**: you are signed in and the servers are no longer faded
(see "Sign in"). Have your IRB password at hand: BIFROST does not keep it, so
it asks for it again.

1. Click **Renew credentials**: in Bifrost transfer, on the card of the server
   at the top of the copy screen, at the right end; in Bifrost mount, on the
   card of the server.
2. A small window opens. Next to **Renew for:**, type how many days you want
   (from 1 to 7, which is the most MinIO allows; it shows 7 by default). On the
   cluster (Open OnDemand) there is nothing to choose: the window tells you the
   pass lasts as long as your session.
3. Click **Renew** (or press Enter). To close the window without renewing,
   click **Cancel**.
4. A second window, **Renew MinIO credentials**, asks for your IRB password.
   Type it and click **Renew**. If you click **Cancel**, the screen says
   **Password not entered**: type it by clicking **Try again**, or go back.
5. A screen shows the progress of the renewal. When it finishes, you go back to
   the screen where you were (in Bifrost mount, the list of servers; renewing
   does not mount the server). You do not have to wait: **Back to copy**
   (Bifrost transfer) or **Back to servers** (Bifrost mount), at the top left,
   takes you back at any moment.

**Expected result**: the label (at the top of the copy screen, or on the
server's card) shows the new time left.

**If something goes wrong**:

- **Enter a value between 1 and 7 days.** or **Invalid number.**: type a whole
  number from 1 to 7 and click **Renew** again.
- If the password window says the password is wrong, type it again.
- If the renewal fails (for example **Cannot connect to MinIO — Connection
  problem**), the renewal screen says what happened and, in the **What you can
  do** box, what to do (usually: check that the Nexica VPN is on). Then click
  **Try again**. You can also go back with **Back to copy** or **Back to
  servers**: you do not need to close the app. This also applies when the app
  renews the pass by itself (when you choose a server whose pass is missing in
  Bifrost transfer, or mount one in Bifrost mount).
- If it says **Wrong username or password**, click **Back to login** and sign in
  again.
- If it keeps failing, send ITS the **error code** shown on that screen (the
  button next to it copies it); see [troubleshooting.md](troubleshooting.md).

### Renew before a copy, a check or a mount

You do not have to remember to renew. Before you start a copy or a check in
Bifrost transfer, BIFROST looks at how much time your access pass has left. A
copy that is running cannot receive a new pass: it stops when its pass expires.
So, on your computer, if 3 days or less are left:

- A window **Credentials expire soon** says how long is left. Click **Renew and
  copy** (or **Renew and check**), type your password, and the copy starts with
  a fresh pass. Click **Continue anyway** to start with the pass you have, or
  **Cancel** to not start.
- If the pass is missing or has already expired, the window is **Credentials
  needed** and you can only renew or cancel. If the renewal fails, a window
  **Credentials not renewed** says why and the copy is not started.

If the pass expires while a copy or a check is running, a notice **The
credentials expired during the copy** (or **…the check**) appears. Click
**Renew and resume**, type your password, and the copy starts again: files
already copied are skipped, but a big folder can take a while to compare
first. A check starts again from the beginning.

On the cluster (Open OnDemand) the pass cannot be extended, so BIFROST only asks
when the pass has already expired.

In Bifrost mount, if the pass of a server has less than 1 day left when you
click **Mount**, BIFROST shows the renewal screen first, asks for your password
and then mounts the server. If a mounted server's pass is about to run out or
has expired, its card says so and offers **Remount** (see
[mount-buckets.md](mount-buckets.md)).

## If something goes wrong

If you see a network or sign-in error, go to
[troubleshooting.md](troubleshooting.md).
