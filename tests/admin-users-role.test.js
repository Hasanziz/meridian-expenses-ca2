const { test } = require('node:test');
const assert = require('node:assert/strict');

test('Only administrators can view the user directory', async () => {
  // 1. Sign in as Jane and keep her session cookie.
  const login = await fetch('http://127.0.0.1:3000/login', {
    method: 'POST',
    body: new URLSearchParams({
      username: 'jdoe',
      password: 'password1'
    }),
    redirect: 'manual'
  });

  assert.equal(login.status, 302, 'Expected a login redirect');
  assert.equal(login.headers.get('location'), '/', 'Expected the claims page');

  const setCookie = login.headers.get('set-cookie') ?? '';
  assert.ok(/^token=[^;]+/.test(setCookie), 'Expected a staff session token');
  const staffCookie = setCookie.split(';')[0];

  // 2. Check that Jane cannot view the directory.
  const staffResponse = await fetch('http://127.0.0.1:3000/admin/users', {
    headers: { Cookie: staffCookie },
    redirect: 'manual'
  });

  assert.equal(staffResponse.status, 403, 'Expected staff access to be forbidden');
  const staffPage = await staffResponse.text();
  assert.match(staffPage, /Forbidden/);
  assert.doesNotMatch(staffPage, /rsmith/, 'Staff should not see directory entries');

  // 3. Sign in separately as the administrator.
  const adminLogin = await fetch('http://127.0.0.1:3000/login', {
    method: 'POST',
    body: new URLSearchParams({
      username: 'admin',
      password: 'admin'
    }),
    redirect: 'manual'
  });

  assert.equal(adminLogin.status, 302, 'Expected an administrator login redirect');
  assert.equal(adminLogin.headers.get('location'), '/', 'Expected the claims page');

  const adminSetCookie = adminLogin.headers.get('set-cookie') ?? '';
  assert.ok(/^token=[^;]+/.test(adminSetCookie), 'Expected an administrator session token');
  const adminCookie = adminSetCookie.split(';')[0];

  // 4. Check that the administrator can view the same directory.
  const adminResponse = await fetch('http://127.0.0.1:3000/admin/users', {
    headers: { Cookie: adminCookie },
    redirect: 'manual'
  });

  assert.equal(adminResponse.status, 200, 'Expected administrator access');
  const adminPage = await adminResponse.text();
  assert.match(adminPage, /rsmith/, 'Expected to see a seeded user in the directory');
});