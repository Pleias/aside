const { readFileSync } = require('node:fs');

// Report fixed step names. Browser error messages can contain credentials.
let step = 'start Chromium';
async function run() {
  const { chromium } = require(process.env.FETCH_E2E_PLAYWRIGHT);
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const browser = await chromium.launch({
    executablePath: process.env.FETCH_E2E_CHROMIUM,
    headless: true,
    args: ['--disable-background-networking', '--proxy-server=http://127.0.0.1:1', '--proxy-bypass-list=127.0.0.1', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
  });
  try {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: input.Base });
    let blocked = false;
    await context.route('**/*', route => {
      if (new URL(route.request().url()).origin === input.Base) return route.continue();
      blocked = true;
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const consoleLog = [];
    page.on('console', message => consoleLog.push(message.text()));
    page.on('pageerror', error => consoleLog.push(error.message));
    const button = (root, name) => root.getByRole('button', { name, exact: true });
    const row = name => page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) });
    const keys = [];
    const names = ['First fixture client', 'Second fixture client'];
    function check(ok) { if (!ok) throw new Error('Check failed'); }
    function noKeys(text) {
      for (const key of keys) check(!text.includes(key.split('.').at(-1)));
    }
    async function checkStorage() {
      noKeys(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage])));
    }
    async function checkList() {
      noKeys(await page.content());
      noKeys(await page.locator('input, textarea').evaluateAll(fields => JSON.stringify(fields.map(field => field.value))));
      await checkStorage();
    }
    async function fetchWithKey(index, key, status) {
      const result = await page.evaluate(async ({ target, key }) => {
        const response = await fetch('/api/v0/fetch?' + new URLSearchParams({ z: target }), {
          credentials: 'omit', cache: 'no-store', redirect: 'error',
          headers: { 'Z-Authorization': 'Bearer ' + key, Accept: 'application/pdf' },
        });
        return { status: response.status, body: await response.text() };
      }, { target: input.Targets[index], key });
      check(result.status === status && (status !== 200 || result.body === input.PDF));
    }

    step = 'open login form';
    await page.goto(input.Base + '/login');
    step = 'fill login form';
    await page.getByLabel('Username').fill(input.User);
    await page.getByLabel('Password', { exact: true }).fill(input.Password);
    step = 'submit login form';
    await button(page, 'Sign in').click();
    step = 'open API Keys from sidebar';
    await page.getByRole('navigation', { name: 'Primary' }).getByRole('link', { name: 'API Keys' }).click();

    for (const [i, name] of names.entries()) {
      step = i === 0 ? 'create first key' : 'create second key';
      await button(page, 'Create key').click();
      const dialog = page.getByRole('dialog');
      await dialog.getByLabel('Name', { exact: true }).fill(name);
      await button(dialog, 'Create key').click();
      const field = dialog.getByLabel('API key', { exact: true });
      const key = await field.inputValue();
      check(key.length > 0 && !keys.includes(key) && !(await field.isEditable()));
      keys.push(key);
      await checkStorage();
      await button(dialog, 'Copy').click();
      await page.waitForFunction(async key => (await navigator.clipboard.readText()) === key, key);
      await page.evaluate(() => navigator.clipboard.writeText(''));
      if (i === 0) {
        await button(dialog, 'Done').click();
      } else {
        step = 'confirm API Keys pathname before leaving';
        check(new URL(page.url()).pathname === '/dashboard/api-keys');
        step = 'navigate to Users with reveal open';
        await page.goto(input.Base + '/dashboard/users');
        // The dashboard shows this heading only after it validates the session.
        step = 'wait for authenticated Users page';
        await page.getByRole('heading', { name: 'Users', exact: true }).waitFor();
        step = 'confirm Users pathname';
        check(new URL(page.url()).pathname === '/dashboard/users');
        step = 'go back from Users';
        await page.goBack();
        step = 'confirm API Keys pathname after Back';
        check(new URL(page.url()).pathname === '/dashboard/api-keys');
      }
      step = 'check reveal dialog is absent';
      await dialog.waitFor({ state: 'detached' });
      step = i === 0 ? 'wait for first key after Done' : 'wait for second key after Back';
      await row(name).waitFor();
      step = 'confirm API Keys pathname with named key visible';
      check(new URL(page.url()).pathname === '/dashboard/api-keys');
      step = 'check key list and storage for secrets';
      await checkList();
    }

    step = 'reload key list';
    const listResponse = page.waitForResponse(response => response.url() === input.Base + '/api/v1/api-keys' && response.request().method() === 'GET');
    await page.reload();
    const list = await listResponse;
    check(list.ok());
    noKeys(await list.text());
    for (const name of names) await row(name).getByText('Active', { exact: true }).waitFor();
    await checkList();

    step = 'fetch with both active keys';
    await fetchWithKey(0, keys[0], 200);
    await fetchWithKey(1, keys[1], 200);
    step = 'revoke first key';
    await button(row(names[0]), 'Revoke key').click();
    await button(page.getByRole('alertdialog'), 'Revoke key').click();
    await row(names[0]).getByText('Revoked', { exact: true }).waitFor();
    await row(names[1]).getByText('Active', { exact: true }).waitFor();
    step = 'fetch after revocation';
    await fetchWithKey(2, keys[0], 401);
    await fetchWithKey(3, keys[1], 200);
    await checkList();
    check(!blocked);
    noKeys(consoleLog.join('\n'));
    // Check logs for the private part, even if a logger removes the public key ID.
    return keys.map(key => key.split('.').at(-1));
  } finally {
    await browser.close();
  }
}

// The Go test reads stdout from a private pipe. Do not send browser logs here.
run().then(secrets => process.stdout.write(JSON.stringify(secrets))).catch(() => {
  process.stdout.write(JSON.stringify({ step }));
  process.exitCode = 1;
});
