import React, { useState } from "react";
import { MessageSquare, Send, ShieldAlert, X } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { chatApi, extractErrorMessage } from "../services/api";
import type { ChatMessageIn, PendingBlockAction } from "../types/api";

interface ChatTurn {
  id: string;
  role: "user" | "assistant";
  content: string;
  tools?: string[];
  pendingAction?: PendingBlockAction | null;
  actionResolved?: string;
}

const SUGGESTED_QUESTIONS = [
  "Which IP attacked the most?",
  "Abhi kya hua?",
  "How many critical incidents are open?",
  "Request to block the top attacker",
];

export const FloatingChatbot: React.FC = () => {
  const { isAdmin } = useAuth();
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [turns, setTurns] = useState<ChatTurn[]>([
    {
      id: "welcome",
      role: "assistant",
      content:
        "Welcome to SecuraAI Assistant. Ask about live attacks, top offending IPs, incidents, or use Roman Urdu (e.g. 'Abhi kya hua?').",
    },
  ]);

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || loading) return;

    setError(null);
    const userTurn: ChatTurn = {
      id: `u-${Date.now()}`,
      role: "user",
      content: trimmed,
    };
    const nextTurns = [...turns, userTurn];
    setTurns(nextTurns);
    setInput("");
    setLoading(true);

    try {
      const history: ChatMessageIn[] = nextTurns
        .filter((t) => t.id !== "welcome")
        .slice(-8, -1)
        .map((t) => ({ role: t.role, content: t.content }));

      const res = await chatApi.sendMessage(trimmed, history);
      setTurns((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: "assistant",
          content: res.reply,
          tools: res.tools_called,
          pendingAction: res.pending_action,
        },
      ]);
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  const handleConfirmBlock = async (
    turnId: string,
    token: string,
    confirm: boolean
  ) => {
    setLoading(true);
    setError(null);
    try {
      const res = await chatApi.confirmBlock(token, confirm);
      setTurns((prev) =>
        prev.map((t) =>
          t.id === turnId
            ? {
                ...t,
                pendingAction: null,
                actionResolved: res.message,
              }
            : t
        )
      );
    } catch (err) {
      setError(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed bottom-6 right-6 z-40">
      {!open ? (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="bg-burgundy text-alabaster border border-charcoal px-5 py-3 flex items-center gap-2.5 hover:bg-vermilion transition-colors"
        >
          <MessageSquare className="w-4 h-4" />
          <span className="editorial-label">SOC AI Assistant</span>
        </button>
      ) : (
        <div className="w-[380px] max-w-[calc(100vw-2rem)] h-[540px] max-h-[80vh] bg-alabaster border border-charcoal flex flex-col">
          {/* Header */}
          <div className="bg-burgundy text-alabaster px-4 py-3 flex items-center justify-between border-b border-charcoal">
            <div>
              <p className="editorial-label text-alabaster/70">SecuraAI Intelligence</p>
              <h3 className="font-serif text-lg font-bold leading-tight">
                Security Assistant
              </h3>
            </div>
            <button
              type="button"
              aria-label="Close chatbot"
              onClick={() => setOpen(false)}
              className="text-alabaster/80 hover:text-white"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Messages */}
          <div className="flex-1 overflow-y-auto p-3 space-y-3">
            {turns.map((turn) => (
              <div
                key={turn.id}
                className={`flex flex-col ${
                  turn.role === "user" ? "items-end" : "items-start"
                }`}
              >
                <div
                  className={`max-w-[88%] px-3.5 py-2.5 text-sm border ${
                    turn.role === "user"
                      ? "bg-burgundy text-alabaster border-charcoal"
                      : "bg-white text-charcoal border-editorial"
                  }`}
                >
                  <p className="whitespace-pre-wrap leading-relaxed">{turn.content}</p>
                  {turn.tools && turn.tools.length > 0 && (
                    <p className="mt-1.5 text-[10px] font-mono uppercase tracking-wider text-slatewarm">
                      Tools: {turn.tools.join(", ")}
                    </p>
                  )}
                </div>

                {turn.pendingAction && (
                  <div className="mt-2 w-[88%] bg-vermilion text-white border border-charcoal p-3 text-xs space-y-2">
                    <div className="flex items-center gap-1.5 font-semibold uppercase tracking-widest">
                      <ShieldAlert className="w-4 h-4" />
                      Confirm Simulated IP Block
                    </div>
                    <div className="font-mono text-white/95">
                      Target IP: {turn.pendingAction.ip}
                    </div>
                    <div className="text-white/90">
                      Reason: {turn.pendingAction.reason}
                    </div>
                    {isAdmin ? (
                      <div className="flex gap-2 pt-1">
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() =>
                            handleConfirmBlock(
                              turn.id,
                              turn.pendingAction!.confirmation_token,
                              true
                            )
                          }
                          className="bg-charcoal text-white px-3 py-1.5 editorial-label hover:bg-white hover:text-charcoal border border-charcoal transition-colors"
                        >
                          Confirm Block
                        </button>
                        <button
                          type="button"
                          disabled={loading}
                          onClick={() =>
                            handleConfirmBlock(
                              turn.id,
                              turn.pendingAction!.confirmation_token,
                              false
                            )
                          }
                          className="bg-white text-charcoal px-3 py-1.5 editorial-label border border-charcoal hover:bg-alabaster transition-colors"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <p className="text-white/90 italic">
                        Admin privileges required to confirm blocking.
                      </p>
                    )}
                  </div>
                )}

                {turn.actionResolved && (
                  <div className="mt-1.5 text-xs font-mono text-burgundy border border-burgundy bg-white px-2.5 py-1">
                    {turn.actionResolved}
                  </div>
                )}
              </div>
            ))}

            {loading && (
              <div className="text-xs font-mono text-slatewarm px-1">
                Querying SOC telemetry...
              </div>
            )}
            {error && (
              <div className="text-xs text-vermilion bg-white border border-vermilion p-2">
                {error}
              </div>
            )}
          </div>

          {/* Suggested Prompts */}
          <div className="px-3 py-2 border-t border-editorial bg-white flex flex-wrap gap-1.5">
            {SUGGESTED_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                disabled={loading}
                onClick={() => sendMessage(q)}
                className="text-[11px] px-2 py-1 border border-editorial bg-alabaster text-charcoal hover:border-charcoal transition-colors"
              >
                {q}
              </button>
            ))}
          </div>

          {/* Input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void sendMessage(input);
            }}
            className="p-2.5 border-t border-charcoal bg-white flex gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask in English or Roman Urdu..."
              className="flex-1 px-3 py-2 text-sm border border-editorial focus:outline-none focus:border-charcoal bg-alabaster"
            />
            <button
              type="submit"
              disabled={loading || !input.trim()}
              aria-label="Send message"
              className="bg-vermilion text-white px-3.5 py-2 border border-charcoal hover:bg-burgundy disabled:opacity-50 transition-colors"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
};
