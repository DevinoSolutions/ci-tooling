import { chromium, firefox, webkit } from "playwright";
import puppeteer from "puppeteer";
import * as playwright from "playwright-core";

export async function a() {
  // ruleid: browser-launch-outside-helper
  const b = await chromium.launch({ headless: true });
  return b;
}

export async function b() {
  // ruleid: browser-launch-outside-helper
  return puppeteer.launch({ args: ["--no-sandbox"] });
}

export async function c() {
  // ruleid: browser-launch-outside-helper
  const f = await firefox.launch();
  // ruleid: browser-launch-outside-helper
  const w = await webkit.launch();
  return [f, w];
}

export async function d() {
  // ruleid: browser-launch-outside-helper
  return playwright.chromium.launch();
}

export async function e() {
  // ruleid: browser-launch-outside-helper
  return chromium.launchPersistentContext("/tmp/profile");
}

export async function fine(browserPool: { launch(): unknown }, page: { goto(u: string): unknown }) {
  // ok: browser-launch-outside-helper
  const viaHelper = await browserPool.launch();
  // ok: browser-launch-outside-helper
  await page.goto("https://example.com");
  // ok: browser-launch-outside-helper
  const exe = chromium.executablePath();
  // ok: browser-launch-outside-helper
  const s = "chromium.launch() in a string";
  return [viaHelper, exe, s];
}
