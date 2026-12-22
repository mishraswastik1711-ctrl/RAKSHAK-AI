import { useEffect, useState } from "react";
import App from "./App";
import AuthPage from "./AuthPage";

import {
  clearAccessToken,
  getAccessToken,
  getCurrentUser,
  loginAccount,
  logoutAccount,
  registerAccount,
  type AuthUser,
} from "./api";

export default function AuthGate() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingSession, setCheckingSession] = useState(true);

  useEffect(() => {
    let active = true;

    async function verifySession() {
      const token = getAccessToken();

      if (!token) {
        if (active) {
          setCheckingSession(false);
        }
        return;
      }

      try {
        const currentUser = await getCurrentUser();

        if (active) {
          setUser(currentUser);
        }
      } catch {
        clearAccessToken();

        if (active) {
          setUser(null);
        }
      } finally {
        if (active) {
          setCheckingSession(false);
        }
      }
    }

    void verifySession();

    return () => {
      active = false;
    };
  }, []);

  async function handleLogin(email: string, password: string) {
    const authenticatedUser = await loginAccount(email, password);
    setUser(authenticatedUser);
  }

  async function handleRegister(email: string, password: string) {
    const registeredUser = await registerAccount(email, password);
    setUser(registeredUser);
  }

  function handleLogout() {
    logoutAccount();
    setUser(null);
  }

  if (checkingSession) {
    return (
      <div className="auth-loading">
        <div className="auth-loading-content">
          <div className="auth-loading-mark">✦</div>
          <strong>RAKSHAK-AI</strong>
          <span>Verifying secure session...</span>
        </div>

        <style>{`
          .auth-loading {
            min-height: 100vh;
            display: grid;
            place-items: center;
            background: #080f1b;
            color: #edf4ff;
            font-family: inherit;
          }

          .auth-loading-content {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 12px;
          }

          .auth-loading-mark {
            color: #58ded2;
            font-size: 34px;
          }

          .auth-loading-content strong {
            letter-spacing: 2px;
          }

          .auth-loading-content span {
            color: #8b9db3;
            font-size: 12px;
          }
        `}</style>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthPage
        onLogin={handleLogin}
        onRegister={handleRegister}
      />
    );
  }

  return (
    <div className="authenticated-app">
      <div className="auth-account-bar">
        <span className="auth-account-email">
          Signed in as <strong>{user.email}</strong>
        </span>

        <button
          type="button"
          onClick={handleLogout}
          className="auth-logout-button"
        >
          Sign out
        </button>
      </div>

      <App />

      <style>{`
        .auth-account-bar {
          min-height: 42px;
          padding: 0 24px;
          box-sizing: border-box;
          display: flex;
          align-items: center;
          justify-content: flex-end;
          gap: 18px;
          background: #080f1b;
          border-bottom: 1px solid #263449;
          color: #94a4b9;
          font-size: 11px;
          position: relative;
          z-index: 5;
        }

        .auth-account-email {
          overflow-wrap: anywhere;
        }

        .auth-account-email strong {
          color: #dce8f6;
          font-weight: 600;
        }

        .auth-logout-button {
          border: 1px solid #34465d;
          border-radius: 6px;
          padding: 6px 12px;
          background: #122136;
          color: #58ded2;
          font-size: 11px;
          cursor: pointer;
        }

        .auth-logout-button:hover {
          background: #1b3047;
        }

        @media (max-width: 480px) {
          .auth-account-bar {
            padding: 7px 12px;
            gap: 9px;
            font-size: 9px;
          }
        }
      `}</style>
    </div>
  );
}