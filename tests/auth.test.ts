import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import { createApp } from "../src/app";

const PASSWORD = "Strong1!pass";

async function registeredVerifiedClient() {
  const app = createApp();
  const api = request(app);
  const reg = await api
    .post("/api/auth/register")
    .send({ name: "Mohamed", email: "mohamed@example.com", password: PASSWORD });
  assert.equal(reg.status, 201);
  const code = reg.body.devOtp as string;
  assert.match(code, /^\d{6}$/);
  const verify = await api
    .post("/api/auth/verify-email")
    .send({ email: "mohamed@example.com", code });
  assert.equal(verify.status, 200);
  return { app, api };
}

test("health check", async () => {
  const res = await request(createApp()).get("/health");
  assert.equal(res.status, 200);
  assert.equal(res.body.status, "ok");
});

test("register rejects a weak password", async () => {
  const res = await request(createApp())
    .post("/api/auth/register")
    .send({ name: "Mo", email: "mo@example.com", password: "123" });
  assert.equal(res.status, 400);
});

test("login is blocked until the email is verified", async () => {
  const app = createApp();
  const api = request(app);
  await api
    .post("/api/auth/register")
    .send({ name: "Mo", email: "mo@example.com", password: PASSWORD });
  const login = await api.post("/api/auth/login").send({ email: "mo@example.com", password: PASSWORD });
  assert.equal(login.status, 403);
});

test("wrong OTP is rejected, correct OTP verifies", async () => {
  const app = createApp();
  const api = request(app);
  const reg = await api
    .post("/api/auth/register")
    .send({ name: "Mo", email: "mo@example.com", password: PASSWORD });
  const wrong = await api
    .post("/api/auth/verify-email")
    .send({ email: "mo@example.com", code: "000000" });
  assert.equal(wrong.status, 400);
  const right = await api
    .post("/api/auth/verify-email")
    .send({ email: "mo@example.com", code: reg.body.devOtp });
  assert.equal(right.status, 200);
  assert.equal(right.body.user.emailVerified, true);
});

test("login + protected route + role guard", async () => {
  const { api } = await registeredVerifiedClient();
  const login = await api
    .post("/api/auth/login")
    .send({ email: "mohamed@example.com", password: PASSWORD });
  assert.equal(login.status, 200);
  assert.ok(login.body.accessToken);
  assert.ok(login.body.refreshToken);

  const me = await api.get("/api/auth/me").set("Authorization", `Bearer ${login.body.accessToken}`);
  assert.equal(me.status, 200);

  const noToken = await api.get("/api/auth/me");
  assert.equal(noToken.status, 401);

  const admin = await api
    .get("/api/auth/admin/ping")
    .set("Authorization", `Bearer ${login.body.accessToken}`);
  assert.equal(admin.status, 403);
});

test("refresh token rotates, and reusing the old one revokes everything", async () => {
  const { api } = await registeredVerifiedClient();
  const login = await api
    .post("/api/auth/login")
    .send({ email: "mohamed@example.com", password: PASSWORD });
  const oldRefresh = login.body.refreshToken as string;

  const rotated = await api.post("/api/auth/refresh").send({ refreshToken: oldRefresh });
  assert.equal(rotated.status, 200);
  assert.notEqual(rotated.body.refreshToken, oldRefresh);

  // Reusing the already-rotated token = suspected theft: all sessions die.
  const reuse = await api.post("/api/auth/refresh").send({ refreshToken: oldRefresh });
  assert.equal(reuse.status, 401);
  const afterTheft = await api
    .post("/api/auth/refresh")
    .send({ refreshToken: rotated.body.refreshToken });
  assert.equal(afterTheft.status, 401);
});

test("5 failed logins lock the account", async () => {
  const { api } = await registeredVerifiedClient();
  for (let i = 0; i < 5; i++) {
    const res = await api
      .post("/api/auth/login")
      .send({ email: "mohamed@example.com", password: "Wrong1!pass" });
    assert.equal(res.status, 401);
  }
  const locked = await api
    .post("/api/auth/login")
    .send({ email: "mohamed@example.com", password: PASSWORD });
  assert.equal(locked.status, 429);
});

test("forgot + reset password flow, old password stops working", async () => {
  const { api } = await registeredVerifiedClient();
  const forgot = await api.post("/api/auth/forgot-password").send({ email: "mohamed@example.com" });
  assert.equal(forgot.status, 200);
  assert.match(forgot.body.devResetToken, /^[a-f0-9]{64}$/);

  const reset = await api
    .post("/api/auth/reset-password")
    .send({ token: forgot.body.devResetToken, newPassword: "NewStrong2@pass" });
  assert.equal(reset.status, 200);

  const oldLogin = await api
    .post("/api/auth/login")
    .send({ email: "mohamed@example.com", password: PASSWORD });
  assert.equal(oldLogin.status, 401);

  const newLogin = await api
    .post("/api/auth/login")
    .send({ email: "mohamed@example.com", password: "NewStrong2@pass" });
  assert.equal(newLogin.status, 200);
});

test("forgot-password never reveals whether the email exists", async () => {
  const res = await request(createApp())
    .post("/api/auth/forgot-password")
    .send({ email: "nobody@example.com" });
  assert.equal(res.status, 200);
  assert.equal(res.body.devResetToken, undefined);
});
