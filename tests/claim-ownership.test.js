const { test } = require('node:test');
const assert = require('node:assert/strict');

test('Jane can read her own claim but cannot read Robâ€™s claim', async () => {
  const login = await fetch('http://127.0.0.1:3000/login', {
    method: 'POST',
    body: new URLSearchParams({
      username: 'jdoe',
      password: 'password1'
    }),
    redirect: 'manual'
  });
  assert.equal(login.status, 302, 'Expected a login redirect');
  assert.equal(login.headers.get('location'), '/', 'Expected Janeâ€™s claims page');

  const setCookie = login.headers.get('set-cookie') ?? '';
  assert.ok(/^token=[^;]+/.test(setCookie), 'Expected a session token');
  const cookie = setCookie.split(';')[0];
  const ownClaim = await fetch('http://127.0.0.1:3000/claim/1', {
    headers: { Cookie: cookie },
    redirect: 'manual'
  });
  assert.equal(ownClaim.status, 200, 'Jane should be able to open her own claim');
  assert.match(await ownClaim.text(), /Dublin Coach/, 'Expected Janeâ€™s Dublin Coach claim');
   const otherClaim = await fetch('http://127.0.0.1:3000/claim/3', {
    headers: { Cookie: cookie },
    redirect: 'manual'
  });
  assert.equal(otherClaim.status, 404, 'Jane should be denied access to Robâ€™s claim');
  assert.doesNotMatch(await otherClaim.text(), /Tesco/, 'Robâ€™s merchant should not be visible');
  // 3. Use the same cookie to request claim 3.
  //    Check for status 404 and confirm "Tesco" is absent.

});
