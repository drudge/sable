const assert = require('node:assert/strict');
const playwright = require('playwright');
const {chromium} = playwright;

// On a phone, a refused Edit Scope save shows its error inline at the top of
// the form while the operator is down by Save. The error scrolls into view
// and covers neither Save nor Cancel.
(async () => {
  const [baseURL] = process.argv.slice(2);
  const browser = await chromium.launch({headless: true, ...(process.env.SABLE_TEST_BROWSER ? {executablePath: process.env.SABLE_TEST_BROWSER} : {})});
  try {
    const context = await browser.newContext({viewport: {width: 390, height: 844}});
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));

    await page.goto(`${baseURL}/dhcp?tab=scopes`);
    await page.getByRole('button', {name: /^Edit scope /}).first().click();
    const dialog = page.getByRole('dialog', {name: 'Edit Scope'}).filter({visible: true});
    await dialog.waitFor();
    await dialog.getByLabel('Range End').fill('203.0.113.5');
    await dialog.getByLabel('Router', {exact: true}).fill('nope');
    // The operator opens Advanced Options and scrolls down the form to Save.
    await dialog.getByText('Advanced Options').click();
    const scrolled = await dialog.evaluate(element => {
      const boxes = [element, ...element.querySelectorAll('*')].filter(box => box.scrollHeight > box.clientHeight + 1 && getComputedStyle(box).overflowY !== 'visible');
      boxes.forEach(box => { box.scrollTop = box.scrollHeight; });
      return boxes.length;
    });
    assert.ok(scrolled > 0, 'the Edit Scope form is taller than a phone screen');
    await dialog.locator('.dialog-footer button[type="submit"]').click();

    const notice = dialog.locator('.dhcp-form-notice [role="alert"]');
    await notice.waitFor();
    console.log(`refused: ${(await notice.innerText()).trim()}`);
    // Two fields were refused, so the message has two lines and shows both.
    const message = await notice.locator('.notification-copy > p').evaluate(element => {
      const style = getComputedStyle(element);
      return {lines: element.textContent.split('\n').length, whiteSpace: style.whiteSpace, shown: Math.round(element.getBoundingClientRect().height / parseFloat(style.lineHeight))};
    });
    assert.equal(message.lines, 2, 'the refused save names both problems');
    assert.equal(message.whiteSpace, 'pre-line');
    assert.ok(message.shown >= 2, 'each problem starts on its own line');
    // Wait for the scroll to settle, then the whole card must sit inside the
    // dialog's visible area: none of it cut off by the dialog's top edge.
    let last = -1, still = 0;
    while (still < 4) {
      await page.waitForTimeout(100);
      const now = await dialog.evaluate(element => element.scrollTop);
      still = now === last ? still + 1 : 0;
      last = now;
    }
    const box = await dialog.evaluate(element => {
      const card = element.querySelector('.dhcp-form-notice [role="alert"]').getBoundingClientRect();
      const top = element.getBoundingClientRect().top + element.clientTop;
      return {cardTop: card.top, cardBottom: card.bottom, visibleTop: top, visibleBottom: top + element.clientHeight};
    });
    assert.ok(box.cardTop >= box.visibleTop - 1, `the refused save error's top ${(box.visibleTop - box.cardTop).toFixed(1)}px is cut off by the dialog's top edge`);
    assert.ok(box.cardBottom <= box.visibleBottom + 1, 'the refused save error ends inside the dialog');
    const covered = await dialog.evaluate(element => {
      const notice = element.querySelector('.dhcp-form-notice [role="alert"]').getBoundingClientRect();
      return [...element.querySelectorAll('.dialog-footer button')].filter(button => {
        const box = button.getBoundingClientRect();
        return box.left < notice.right && notice.left < box.right && box.top < notice.bottom && notice.top < box.bottom;
      }).map(button => button.textContent.trim());
    });
    assert.deepEqual(covered, [], 'the refused save error covers no dialog button');
    console.log('PASS a refused Edit Scope save scrolls its error into view on a phone');

    // However the dialog closes, it opens again without the old error.
    const closes = {
      Cancel: () => dialog.locator('.dialog-footer [data-dialog-close]').click(),
      Escape: () => page.keyboard.press('Escape'),
    };
    for (const [name, close] of Object.entries(closes)) {
      if (!await dialog.isVisible()) {
        await page.getByRole('button', {name: /^Edit scope /}).first().click();
        await dialog.waitFor();
        await dialog.locator('.dialog-footer button[type="submit"]').click();
      }
      await notice.waitFor();
      await close();
      await dialog.waitFor({state: 'hidden'});
      await page.getByRole('button', {name: /^Edit scope /}).first().click();
      await dialog.waitFor();
      assert.equal(await notice.count(), 0, `the old error is gone after ${name} and reopening`);
      assert.equal(await dialog.locator('.dhcp-form-notice').isVisible(), false, `the empty notice takes no room after ${name}`);
      await dialog.locator('.dialog-footer [data-dialog-close]').click();
      await dialog.waitFor({state: 'hidden'});
    }
    console.log('PASS a reopened dialog starts without its old error');
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
