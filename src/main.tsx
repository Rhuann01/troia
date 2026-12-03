import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

// Native desktop behavior: disable browser context menu, reload/back shortcuts
window.addEventListener("contextmenu", (e) => {
  const target = e.target as HTMLElement | null;
  if (
    target &&
    (target.tagName === "INPUT" ||
      target.tagName === "TEXTAREA" ||
      target.closest("pre, code, .select-text"))
  ) {
    return;
  }
  e.preventDefault();
});

window.addEventListener("keydown", (e) => {
  const key = e.key.toLowerCase();
  if (
    e.key === "F5" ||
    ((e.ctrlKey || e.metaKey) && (key === "r" || key === "p" || key === "f5")) ||
    (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight"))
  ) {
    e.preventDefault();
  }
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
