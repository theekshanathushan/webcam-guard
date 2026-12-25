import { createRoot } from 'react-dom/client';
import { Amplify } from 'aws-amplify';
import { Authenticator } from '@aws-amplify/ui-react';
import '@aws-amplify/ui-react/styles.css';
import outputs from '../amplify_outputs.json';
import App from './App';

Amplify.configure(outputs);

const CSS = `
body{margin:0;background:radial-gradient(circle at 50% 0,#1b2a1f 0,#0f1411 55%) fixed #0f1411;color:#eef4ef;font-family:"Segoe UI",system-ui,sans-serif}
#root{width:100%;max-width:none;margin:0;border:0}
:root [data-amplify-authenticator]{min-height:100vh;align-content:center;padding:24px 16px;--amplify-fonts-default-variable:"Segoe UI";--amplify-fonts-default-static:"Segoe UI"}
:root [data-amplify-authenticator] [data-amplify-container]{width:100%;max-width:440px;justify-self:center}
.auth-head{text-align:center;margin-bottom:20px}
.auth-head .logo{font-size:44px}
.auth-head h1{margin:4px 0;font-size:28px;color:#eef4ef}
.auth-head p,.auth-foot{margin:0;color:#9fb0a4;font-size:15px;text-align:center}
.auth-foot{margin-top:18px}
:root [data-amplify-authenticator] [data-amplify-router]{background:#171e19;border:1px solid #29342c;border-radius:18px;overflow:hidden;box-shadow:0 20px 60px #0008}
:root [data-amplify-authenticator] [data-amplify-form]{padding:24px}
:root [data-amplify-authenticator] .amplify-heading{color:#eef4ef;font-size:20px}
:root [data-amplify-authenticator] .amplify-text{color:#c5d2c8}
:root [data-amplify-authenticator] .amplify-tabs__item{background:#121814;border-color:#29342c;color:#9fb0a4;font-weight:600}
:root [data-amplify-authenticator] .amplify-tabs__item--active,
:root [data-amplify-authenticator] .amplify-tabs__item[data-state="active"]{background:#171e19;border-top-color:#b5f36a;color:#b5f36a}
:root [data-amplify-authenticator] .amplify-label{color:#eef4ef;font-weight:600}
:root [data-amplify-authenticator] .amplify-input{background:#0f1411;border-color:#36443a;color:#eef4ef;min-height:46px}
:root [data-amplify-authenticator] .amplify-input::placeholder{color:#6f8175}
:root [data-amplify-authenticator] .amplify-input:focus{border-color:#b5f36a;box-shadow:0 0 0 2px #b5f36a55}
:root [data-amplify-authenticator] .amplify-field-group__outer-end button{background:#1d2620;border-color:#36443a;color:#eef4ef}
:root [data-amplify-authenticator] .amplify-button--primary{background:#b5f36a;border-color:#b5f36a;color:#10160f;font-weight:700;min-height:46px;border-radius:10px}
:root [data-amplify-authenticator] .amplify-button--primary:hover{background:#c8ff85}
:root [data-amplify-authenticator] .amplify-button--link{color:#8fc7ff}
:root [data-amplify-authenticator] .amplify-button--link:hover{background:#1d2620}
:root [data-amplify-authenticator] .amplify-alert--error{background:#3a1e1e;color:#ffb4b4}
:root [data-amplify-authenticator] .amplify-field__error-message{color:#ff9a9a}
`;

const components = {
  Header: () => (
    <div className="auth-head">
      <div className="logo" aria-hidden="true">🛡️</div>
      <h1>Webcam Guard</h1>
      <p>See and control which apps use your camera.</p>
    </div>
  ),
  Footer: () => <p className="auth-foot">Camera video is never uploaded, only app activity.</p>,
};

const email = { label: 'Email', placeholder: 'you@example.com' };
const password = { label: 'Password', placeholder: 'Enter your password' };
const formFields = {
  signIn: { username: email, password },
  signUp: {
    email: { ...email, order: 1 },
    password: { ...password, placeholder: 'At least 8 characters', order: 2 },
    confirm_password: { label: 'Confirm password', placeholder: 'Type it again', order: 3 },
  },
  forgotPassword: { username: email },
};

createRoot(document.getElementById('root')!).render(
  <>
    <style>{CSS}</style>
    <Authenticator components={components} formFields={formFields}>
      <App />
    </Authenticator>
  </>,
);