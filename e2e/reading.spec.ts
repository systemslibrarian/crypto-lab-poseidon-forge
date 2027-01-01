import { expect, test } from '@playwright/test';
import { boot } from './gate';

const dois = ['10.6028/NIST.FIPS.180-4', '10.1007/978-3-662-53887-6_7', '10.1007/BFb0052332', '10.1007/978-3-030-45724-2_23', '10.46586/tosc.v2022.i3.73-101', '10.1007/978-3-030-64837-4_16', '10.46586/tosc.v2020.i3.1-45'];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  await expect(section.locator('li')).toHaveCount(8);
  await expect(section.locator('a[href="https://www.usenix.org/conference/usenixsecurity21/presentation/grassi"]')).toHaveCount(1);
  const links = section.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
    dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
  );

  await page.getByRole('tab', { name: 'Challenge', exact: true }).click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(section).toBeVisible();
});
