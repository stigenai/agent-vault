import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "vite";
import { createElement } from "react";
import { renderToString } from "react-dom/server";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";

async function render(status) {
  globalThis.fetch = async () => new Response(JSON.stringify(status), { status: 200 });
  const vite = await createServer({
    root: import.meta.dirname + "/..",
    server: { middlewareMode: true, hmr: false, ws: false },
    appType: "custom",
    logLevel: "error",
  });
  try {
    const { router } = await vite.ssrLoadModule("/src/router.tsx");
    router.update({ ...router.options, history: createMemoryHistory({ initialEntries: ["/register"] }) });
    await router.load();
    return renderToString(createElement(RouterProvider, { router }));
  } finally {
    await vite.close();
  }
}

test("no owner: the first-user form", async () => {
  const html = await render({ initialized: false, needs_first_user: true });
  assert.match(html, /<form/);
  assert.match(html, /Create Owner Account/);
});

test("closed first registration: the server text, no form and no login link", async () => {
  const html = await render({
    initialized: false,
    needs_first_user: true,
    first_registration_closed: "Registration is <closed>.",
  });
  assert.doesNotMatch(html, /<form/);
  assert.doesNotMatch(html, /Log in/i);
  assert.ok(html.includes("Registration is &lt;closed&gt;."), html);
});

test("owner exists: the form and the login link", async () => {
  const html = await render({ initialized: true, needs_first_user: false });
  assert.match(html, /<form/);
  assert.match(html, /Create Account/);
  assert.match(html, /Log in/);
});

test("invite only: the notice", async () => {
  const html = await render({ initialized: true, needs_first_user: false, invite_only: true });
  assert.doesNotMatch(html, /<form/);
  assert.match(html, /Invite Only/);
});
