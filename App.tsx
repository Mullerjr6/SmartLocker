import React, {
  useEffect,
  useRef,
  useState,
} from "react";
import {
  ActivityIndicator,
  Alert,
  Modal,
  Platform,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";
import {
  SafeAreaProvider,
  SafeAreaView,
} from "react-native-safe-area-context";

import { makeRedirectUri } from "expo-auth-session";
import * as QueryParams from "expo-auth-session/build/QueryParams";
import * as LocalAuthentication from "expo-local-authentication";
import * as SecureStore from "expo-secure-store";
import * as WebBrowser from "expo-web-browser";
import type { Session } from "@supabase/supabase-js";

import {
  supabase,
  supabaseConfigured,
} from "./src/lib/supabase";

WebBrowser.maybeCompleteAuthSession();

type LockerEvent = {
  id: string | number;
  locker_id: string;
  event_type: string;
  source: string | null;
  message: string | null;
  metadata: Record<string, unknown> | null;
  created_at: string;
};

type Aba =
  | "inicio"
  | "historico"
  | "dispositivo"
  | "configuracoes";

type Usuario = {
  id: string;
  name: string;
  email: string;
};

type UsuarioAutorizado = {
  email: string;
  name: string | null;
  active: boolean;
};

type ResultadoAutorizacao = {
  usuario: Usuario | null;
  erro: {
    code: string;
    message: string;
    details: string | null;
  } | null;
};

type LockerMembership = {
  locker_id: string;
  role: string;
  can_open: boolean;
  can_view_history: boolean;
};

type RealLocker = {
  id: string;
  name: string;
  device_id: string;
  is_online: boolean;
  is_locked: boolean;
  alarm_active: boolean;
  vibration_detected: boolean;
  buzzer_active: boolean;
  last_seen: string | null;
  updated_at: string | null;
};

type LockerCommandStatus =
  | "pending"
  | "processing"
  | "completed"
  | "failed";

type LockerCommand = "OPEN" | "LOCK";

type LockerCommandResumo = {
  id: string;
  command: LockerCommand;
  status: LockerCommandStatus;
  error_message?: string | null;
};

const PIN_PADRAO = "1234";
const LIMITE_HEARTBEAT_MS = 25_000;
const CALLBACK_OAUTH_NATIVO =
  "smartlocker://google-auth";

const ABAS: {
  id: Aba;
  icone: string;
  rotulo: string;
}[] = [
  { id: "inicio", icone: "⌂", rotulo: "Início" },
  { id: "historico", icone: "◷", rotulo: "Histórico" },
  { id: "dispositivo", icone: "⌁", rotulo: "Dispositivo" },
  { id: "configuracoes", icone: "⚙", rotulo: "Config." },
];

function obterRedirectUrl() {
  if (Platform.OS === "web") {
    if (typeof window !== "undefined") {
      return window.location.origin;
    }

    return makeRedirectUri();
  }

  return CALLBACK_OAUTH_NATIVO;
}

async function criarSessaoDaUrl(url: string) {
  if (!supabase) {
    throw new Error("Supabase não configurado.");
  }

  const { params, errorCode } =
    QueryParams.getQueryParams(url);

  console.log("[AUTH] Callback received");

  const erroCallback =
    errorCode ?? params.error_code ?? params.error;

  if (erroCallback) {
    throw new Error(
      params.error_description ?? erroCallback
    );
  }

  const accessToken = params.access_token;
  const refreshToken = params.refresh_token;

  if (params.code) {
    console.log("[AUTH] PKCE code received");

    const { data, error } =
      await supabase.auth.exchangeCodeForSession(
        params.code
      );

    if (error) {
      throw error;
    }

    if (!data.session) {
      throw new Error(
        "O Supabase não criou a sessão PKCE."
      );
    }

    console.log(
      "[AUTH] Session created:",
      data.session.user.email ?? null
    );

    return;
  }

  if (!accessToken || !refreshToken) {
    throw new Error(
      "A autenticação não retornou uma sessão válida."
    );
  }

  console.log("[AUTH] OAuth tokens received");

  const { data, error } =
    await supabase.auth.setSession({
      access_token: accessToken,
      refresh_token: refreshToken,
    });

  if (error) {
    throw error;
  }

  if (!data.session) {
    throw new Error(
      "O Supabase não criou a sessão OAuth."
    );
  }

  console.log(
    "[AUTH] Session created:",
    data.session.user.email ?? null
  );
}

async function buscarUsuarioAutorizado(
  session: Session
): Promise<ResultadoAutorizacao> {
  if (!supabase) {
    return {
      usuario: null,
      erro: {
        code: "SUPABASE_NOT_CONFIGURED",
        message: "Supabase não configurado.",
        details: null,
      },
    };
  }

  const emailGoogle = session.user.email
    ?.trim()
    .toLowerCase();

  if (!emailGoogle) {
    return { usuario: null, erro: null };
  }

  console.log("[AUTH] User:", emailGoogle);

  const { data, error } = await supabase
    .from("authorized_users")
    .select("email, name, active")
    .eq("email", emailGoogle)
    .maybeSingle<UsuarioAutorizado>();

  if (error) {
    const erroAutorizacao = {
      code: error.code,
      message: error.message,
      details: error.details,
    };

    console.log(
      "[AUTH] Authorization error:",
      erroAutorizacao
    );

    return {
      usuario: null,
      erro: erroAutorizacao,
    };
  }

  console.log(
    "[AUTH] Authorized user:",
    data
      ? {
          email: data.email,
          name: data.name,
          active: data.active,
        }
      : null
  );

  if (!data || data.active !== true) {
    return { usuario: null, erro: null };
  }

  const nomeTabela = data.name?.trim();
  const metadata = session.user.user_metadata;
  const nomeGoogle =
    (typeof metadata?.full_name === "string" &&
      metadata.full_name.trim()) ||
    (typeof metadata?.name === "string" &&
      metadata.name.trim()) ||
    "Usuário Google";

  return {
    usuario: {
      id: session.user.id,
      name: nomeTabela || nomeGoogle,
      email: data.email || emailGoogle,
    },
    erro: null,
  };
}

function resumirSessao(session: Session | null) {
  if (!session) {
    return null;
  }

  return {
    userId: session.user.id,
    email: session.user.email ?? null,
    expiresAt: session.expires_at ?? null,
  };
}

function registrarFormatoCallbackWeb() {
  if (
    Platform.OS !== "web" ||
    typeof window === "undefined"
  ) {
    return;
  }

  const url = new URL(window.location.href);
  const hash = new URLSearchParams(
    url.hash.replace(/^#/, "")
  );
  const possuiCallback =
    url.searchParams.has("code") ||
    hash.has("access_token") ||
    hash.has("refresh_token") ||
    url.searchParams.has("error") ||
    hash.has("error");

  if (!possuiCallback) {
    return;
  }

  console.log("[AUTH] OAuth callback:", {
    hasCode: url.searchParams.has("code"),
    hasAccessToken: hash.has("access_token"),
    hasRefreshToken: hash.has("refresh_token"),
    error:
      url.searchParams.get("error") ??
      hash.get("error") ??
      null,
    errorCode:
      url.searchParams.get("error_code") ??
      hash.get("error_code") ??
      null,
    errorDescription:
      url.searchParams.get("error_description") ??
      hash.get("error_description") ??
      null,
  });
}

registrarFormatoCallbackWeb();

function obterIniciais(nome: string) {
  return nome
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((parte) => parte.charAt(0).toUpperCase())
    .join("") || "SL";
}

function formatarUltimaComunicacao(
  valor: string | null
) {
  if (!valor) {
    return "Sem comunicação";
  }

  const data = new Date(valor);

  if (Number.isNaN(data.getTime())) {
    return valor;
  }

  return data.toLocaleString("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function formatarDataEvento(valor: string) {
  const data = new Date(valor);

  if (Number.isNaN(data.getTime())) {
    return "Data indisponível";
  }

  const agora = new Date();
  const ontem = new Date(agora);
  ontem.setDate(agora.getDate() - 1);

  const mesmaData = (a: Date, b: Date) =>
    a.getFullYear() === b.getFullYear() &&
    a.getMonth() === b.getMonth() &&
    a.getDate() === b.getDate();
  const horario = data.toLocaleTimeString("pt-BR", {
    hour: "2-digit",
    minute: "2-digit",
  });

  if (mesmaData(data, agora)) {
    return `Hoje, ${horario}`;
  }

  if (mesmaData(data, ontem)) {
    return `Ontem, ${horario}`;
  }

  return `${data.toLocaleDateString("pt-BR")}, ${horario}`;
}

function obterTimestampEvento(valor: string) {
  const timestamp = new Date(valor).getTime();
  return Number.isFinite(timestamp) ? timestamp : 0;
}

function obterSensorEvento(evento: LockerEvent) {
  const sensor = evento.metadata?.sensor;
  return typeof sensor === "string" && sensor.trim()
    ? sensor.trim()
    : null;
}

function obterApresentacaoEvento(evento: LockerEvent) {
  const origem = evento.source
    ? formatarOrigemEvento(evento.source)
    : "SmartLocker";

  switch (evento.event_type) {
    case "VIBRATION_ALERT":
      return {
        titulo: "ALERTA DE SEGURANÇA",
        subtitulo: "Vibração ou impacto detectado",
        icone: "🚨",
        variante: "alerta" as const,
      };
    case "OPEN_COMPLETED":
      return {
        titulo: "Cofre destravado",
        subtitulo: `OPEN • ${origem} • Concluído`,
        icone: "✓",
        variante: "sucesso" as const,
      };
    case "OPEN_FAILED":
      return {
        titulo: "Falha ao destravar",
        subtitulo: `OPEN • ${origem} • Falhou`,
        icone: "!",
        variante: "falha" as const,
      };
    case "LOCK_COMPLETED":
      return {
        titulo: "Cofre travado",
        subtitulo: `LOCK • ${origem} • Concluído`,
        icone: "✓",
        variante: "sucesso" as const,
      };
    case "LOCK_FAILED":
      return {
        titulo: "Falha ao trancar",
        subtitulo: `LOCK • ${origem} • Falhou`,
        icone: "!",
        variante: "falha" as const,
      };
    default:
      return {
        titulo: evento.event_type,
        subtitulo: "Evento registrado pelo SmartLocker",
        icone: "•",
        variante: "neutro" as const,
      };
  }
}

function lockerEventValido(
  evento: unknown
): evento is LockerEvent {
  if (!evento || typeof evento !== "object") {
    return false;
  }

  const candidato = evento as Partial<LockerEvent>;
  return (
    (typeof candidato.id === "string" ||
      (typeof candidato.id === "number" &&
        Number.isFinite(candidato.id))) &&
    typeof candidato.locker_id === "string" &&
    typeof candidato.event_type === "string" &&
    typeof candidato.created_at === "string"
  );
}

function obterFeedbackComando(
  command: LockerCommand,
  status: LockerCommandStatus
) {
  switch (status) {
    case "pending":
      return command === "OPEN"
        ? "Aguardando o SmartLocker destravar"
        : "Aguardando o SmartLocker trancar";
    case "processing":
      return command === "OPEN"
        ? "SmartLocker executando a abertura"
        : "SmartLocker executando o fechamento";
    case "completed":
      return "Comando concluído; sincronizando estado real";
    case "failed":
      return command === "OPEN"
        ? "Não foi possível abrir o SmartLocker"
        : "Não foi possível trancar o SmartLocker";
  }
}

function comandoLockerValido(
  command: unknown
): command is LockerCommand {
  return command === "OPEN" || command === "LOCK";
}

function formatarOrigemEvento(origem: string) {
  switch (origem.toLowerCase()) {
    case "app":
      return "Aplicativo";
    case "device":
    case "esp32":
      return "Dispositivo";
    default:
      return origem;
  }
}

function statusComandoValido(
  status: unknown
): status is LockerCommandStatus {
  return (
    status === "pending" ||
    status === "processing" ||
    status === "completed" ||
    status === "failed"
  );
}

function SmartLockerApp() {
  const [usuario, setUsuario] =
    useState<Usuario | null>(null);
  const [carregandoSessao, setCarregandoSessao] =
    useState(true);
  const [entrandoComGoogle, setEntrandoComGoogle] =
    useState(false);
  const [abaAtiva, setAbaAtiva] =
    useState<Aba>("inicio");

  const [modalPin, setModalPin] = useState(false);
  const [pinDigitado, setPinDigitado] = useState("");

  const [eventos, setEventos] = useState<LockerEvent[]>([]);
  const [historyLoading, setHistoryLoading] =
    useState(false);
  const [historyError, setHistoryError] =
    useState<string | null>(null);

  const [lockerMembership, setLockerMembership] =
    useState<LockerMembership | null>(null);
  const [realLocker, setRealLocker] =
    useState<RealLocker | null>(null);
  const [lockerLoading, setLockerLoading] =
    useState(false);
  const [lockerError, setLockerError] =
    useState<string | null>(null);

  const [commandLoading, setCommandLoading] =
    useState(false);
  const [commandError, setCommandError] =
    useState<string | null>(null);
  const [comandoAtual, setComandoAtual] =
    useState<LockerCommandResumo | null>(null);
  const [relogioHeartbeat, setRelogioHeartbeat] =
    useState(() => Date.now());
  const commandSendingRef = useRef(false);

  useEffect(() => {
    prepararPin();
  }, []);

  useEffect(() => {
    if (!supabase) {
      setCarregandoSessao(false);
      return;
    }

    const authClient = supabase;

    let ativo = true;
    let tokenEmValidacao: string | null = null;
    let validacaoAtual = 0;

    async function verificarSessao(
      session: Session | null
    ) {
      if (!session) {
        validacaoAtual += 1;
        tokenEmValidacao = null;

        if (ativo) {
          setUsuario(null);
          setCarregandoSessao(false);
        }

        return;
      }

      if (tokenEmValidacao === session.access_token) {
        return;
      }

      const idValidacao = ++validacaoAtual;
      tokenEmValidacao = session.access_token;

      if (ativo) {
        setCarregandoSessao(true);
      }

      const resultadoAutorizacao =
        await buscarUsuarioAutorizado(session);

      if (
        !ativo ||
        idValidacao !== validacaoAtual
      ) {
        return;
      }

      if (!resultadoAutorizacao.usuario) {
        await authClient.auth.signOut();

        if (ativo) {
          setUsuario(null);
          setCarregandoSessao(false);

          if (resultadoAutorizacao.erro) {
            Alert.alert(
              "Erro ao verificar autorização",
              "A sessão Google foi criada, mas o Supabase não permitiu consultar authorized_users. Verifique a policy de SELECT da tabela."
            );
          } else {
            Alert.alert(
              "Usuário não autorizado",
              "Esta conta Google não possui acesso ativo ao SmartLocker."
            );
          }
        }

        return;
      }

      setUsuario(resultadoAutorizacao.usuario);
      setAbaAtiva("inicio");
      setCarregandoSessao(false);
    }

    void authClient.auth
      .getSession()
      .then(({ data, error }) => {
        if (!ativo) {
          return;
        }

        if (error) {
          console.log(
            "[AUTH] Initial session error:",
            {
              name: error.name,
              message: error.message,
            }
          );
          setUsuario(null);
          setCarregandoSessao(false);
          return;
        }

        console.log(
          "[AUTH] Initial session:",
          resumirSessao(data.session)
        );

        void verificarSessao(data.session);
      })
      .catch((error: unknown) => {
        if (!ativo) {
          return;
        }

        console.log(
          "[AUTH] Initial session error:",
          error instanceof Error
            ? error.message
            : "Erro desconhecido"
        );
        setUsuario(null);
        setCarregandoSessao(false);
      });

    const {
      data: { subscription },
    } = authClient.auth.onAuthStateChange(
      (event, session) => {
        console.log("[AUTH] Auth event:", event);
        console.log(
          "[AUTH] User:",
          session?.user?.email ?? null
        );

        if (event === "SIGNED_OUT") {
          validacaoAtual += 1;
          tokenEmValidacao = null;

          if (ativo) {
            setUsuario(null);
            setCarregandoSessao(false);
          }

          return;
        }

        if (
          event === "INITIAL_SESSION" ||
          event === "SIGNED_IN" ||
          event === "USER_UPDATED" ||
          event === "TOKEN_REFRESHED"
        ) {
          setTimeout(() => {
            if (ativo) {
              void verificarSessao(session);
            }
          }, 0);
        }
      }
    );

    return () => {
      ativo = false;
      subscription.unsubscribe();
    };
  }, []);

  useEffect(() => {
    let ativo = true;

    if (!usuario || !supabase) {
      setLockerMembership(null);
      setRealLocker(null);
      setLockerLoading(false);
      setLockerError(null);
      commandSendingRef.current = false;
      setCommandLoading(false);
      setCommandError(null);
      setComandoAtual(null);
      return () => {
        ativo = false;
      };
    }

    const authClient = supabase;
    const userId = usuario.id;

    async function carregarLockerReal() {
      setLockerLoading(true);
      setLockerError(null);
      setLockerMembership(null);
      setRealLocker(null);

      console.log("[LOCKER] Loading membership");

      const { data: membership, error: membershipError } =
        await authClient
          .from("locker_members")
          .select(
            "locker_id, role, can_open, can_view_history"
          )
          .eq("user_id", userId)
          .maybeSingle<LockerMembership>();

      if (!ativo) {
        return;
      }

      if (membershipError) {
        console.log("[LOCKER] Membership error:", {
          code: membershipError.code,
          message: membershipError.message,
          details: membershipError.details,
        });
        setLockerError(
          "Não foi possível carregar o SmartLocker."
        );
        setLockerLoading(false);
        return;
      }

      console.log("[LOCKER] Membership loaded");

      if (!membership) {
        setLockerError(
          "Nenhum SmartLocker vinculado à sua conta."
        );
        setLockerLoading(false);
        return;
      }

      setLockerMembership(membership);
      console.log(
        "[LOCKER] Locker ID:",
        membership.locker_id
      );
      console.log("[LOCKER] Loading locker");

      const { data: locker, error: lockerErrorResult } =
        await authClient
          .from("smart_lockers")
          .select(
            "id, name, device_id, is_online, is_locked, alarm_active, vibration_detected, buzzer_active, last_seen, updated_at"
          )
          .eq("id", membership.locker_id)
          .maybeSingle<RealLocker>();

      if (!ativo) {
        return;
      }

      if (lockerErrorResult) {
        console.log("[LOCKER] Locker error:", {
          code: lockerErrorResult.code,
          message: lockerErrorResult.message,
          details: lockerErrorResult.details,
        });
        setLockerError(
          "Não foi possível carregar o SmartLocker."
        );
        setLockerLoading(false);
        return;
      }

      if (!locker) {
        console.log(
          "[LOCKER] Locker error:",
          "Registro não encontrado ou bloqueado por RLS."
        );
        setLockerError(
          "Não foi possível carregar o SmartLocker."
        );
        setLockerLoading(false);
        return;
      }

      setRealLocker(locker);
      setLockerLoading(false);

      console.log("[LOCKER] Locker loaded");
      console.log("[LOCKER] Device:", locker.device_id);
      console.log("[LOCKER] Online:", locker.is_online);
      console.log("[LOCKER] Locked:", locker.is_locked);
    }

    void carregarLockerReal();

    return () => {
      ativo = false;
    };
  }, [usuario?.id]);

  useEffect(() => {
    const lockerId = lockerMembership?.locker_id;

    if (!supabase || !lockerId) {
      return;
    }

    const authClient = supabase;
    const channel = authClient
      .channel(`smart-locker-${lockerId}`)
      .on(
        "postgres_changes",
        {
          event: "UPDATE",
          schema: "public",
          table: "smart_lockers",
          filter: `id=eq.${lockerId}`,
        },
        (payload) => {
          const lockerAtualizado =
            payload.new as RealLocker;

          if (lockerAtualizado.id !== lockerId) {
            return;
          }

          console.log(
            "[LOCKER] Realtime update received"
          );
          setRealLocker(lockerAtualizado);
          setLockerError(null);
        }
      )
      .subscribe((status) => {
        console.log(
          "[LOCKER] Realtime status:",
          status
        );
      });

    return () => {
      console.log("[LOCKER] Realtime removed");
      void authClient.removeChannel(channel);
    };
  }, [lockerMembership?.locker_id]);

  useEffect(() => {
    if (!usuario || !realLocker) {
      return;
    }

    setRelogioHeartbeat(Date.now());

    const intervalo = setInterval(() => {
      setRelogioHeartbeat(Date.now());
    }, 5_000);

    return () => clearInterval(intervalo);
  }, [usuario?.id, realLocker?.id]);

  useEffect(() => {
    let ativo = true;
    const lockerId = lockerMembership?.locker_id;

    if (!supabase || !usuario || !lockerId) {
      return () => {
        ativo = false;
      };
    }

    const authClient = supabase;

    async function carregarComandoAtivo() {
      console.log("[COMMAND] Loading active command");

      const { data, error } = await authClient
        .from("locker_commands")
        .select("id, command, status")
        .eq("locker_id", lockerId)
        .in("command", ["OPEN", "LOCK"])
        .in("status", ["pending", "processing"])
        .limit(1)
        .maybeSingle<LockerCommandResumo>();

      if (!ativo) {
        return;
      }

      if (error) {
        console.log("[COMMAND] Active command load error:", {
          code: error.code,
          message: error.message,
          details: error.details,
        });
        return;
      }

      if (data) {
        console.log("[COMMAND] Active command loaded:", {
          id: data.id,
          command: data.command,
          status: data.status,
        });
        setComandoAtual(data);
      }
    }

    void carregarComandoAtivo();

    return () => {
      ativo = false;
    };
  }, [usuario?.id, lockerMembership?.locker_id]);

  useEffect(() => {
    const lockerId = lockerMembership?.locker_id;
    const commandId = comandoAtual?.id;
    const commandType = comandoAtual?.command;

    if (
      !supabase ||
      !lockerId ||
      !commandId ||
      !commandType
    ) {
      return;
    }

    const authClient = supabase;
    const channel = authClient
      .channel(`locker-command-${lockerId}-${commandId}`)
      .on(
        "postgres_changes",
        {
          event: "UPDATE",
          schema: "public",
          table: "locker_commands",
          filter: `locker_id=eq.${lockerId}`,
        },
        (payload) => {
          const command = payload.new as {
            id?: unknown;
            command?: unknown;
            status?: unknown;
            error_message?: unknown;
          };

          if (
            command.id !== commandId ||
            !statusComandoValido(command.status)
          ) {
            return;
          }

          console.log(
            "[COMMAND] Realtime status:",
            command.status
          );
          const errorMessage =
            typeof command.error_message === "string"
              ? command.error_message
              : null;
          setComandoAtual({
            id: commandId,
            command: comandoLockerValido(command.command)
              ? command.command
              : commandType,
            status: command.status,
            error_message: errorMessage,
          });

          if (command.status === "failed") {
            console.log("[COMMAND] Command failed:", {
              id: commandId,
              command: commandType,
              errorMessage,
            });
            setCommandError(
              commandType === "OPEN"
                ? "Não foi possível abrir o SmartLocker."
                : "Não foi possível trancar o SmartLocker."
            );
          } else {
            setCommandError(null);
          }
        }
      )
      .subscribe((status) => {
        console.log(
          "[COMMAND] Realtime subscription:",
          status
        );
      });

    return () => {
      console.log("[COMMAND] Realtime removed");
      void authClient.removeChannel(channel);
    };
  }, [
    lockerMembership?.locker_id,
    comandoAtual?.id,
    comandoAtual?.command,
  ]);

  useEffect(() => {
    let ativo = true;
    const lockerId = lockerMembership?.locker_id;
    const canViewHistory =
      lockerMembership?.can_view_history === true;

    setEventos([]);
    setHistoryError(null);

    if (!usuario || !supabase || !lockerId) {
      setHistoryLoading(false);
      return () => {
        ativo = false;
      };
    }

    if (!canViewHistory) {
      setHistoryLoading(false);
      setHistoryError(
        "Você não possui permissão para visualizar o histórico."
      );
      return () => {
        ativo = false;
      };
    }

    const authClient = supabase;
    const userId = usuario.id;

    async function carregarHistoricoReal() {
      setHistoryLoading(true);
      console.log("[HISTORY] Loading locker events");

      const {
        data: { session },
        error: sessionError,
      } = await authClient.auth.getSession();

      if (!ativo) {
        return;
      }

      if (
        sessionError ||
        !session ||
        session.user.id !== userId
      ) {
        setHistoryError(
          "Não foi possível validar sua sessão para carregar o histórico."
        );
        setHistoryLoading(false);
        return;
      }

      const { data, error } = await authClient
        .from("locker_events")
        .select(
          "id, locker_id, event_type, source, message, metadata, created_at"
        )
        .eq("locker_id", lockerId)
        .order("created_at", { ascending: false })
        .limit(50)
        .returns<LockerEvent[]>();

      if (!ativo) {
        return;
      }

      if (error) {
        console.log("[HISTORY] Load error:", {
          code: error.code,
          message: error.message,
          details: error.details,
        });
        setHistoryError(
          "Não foi possível carregar os eventos agora."
        );
        setHistoryLoading(false);
        return;
      }

      const eventosCarregados = (data ?? []).filter(
        lockerEventValido
      );
      setEventos((eventosRealtime) => {
        const ids = new Set<string>();

        return [
          ...eventosCarregados,
          ...eventosRealtime,
        ]
          .filter((evento) => {
            const id = String(evento.id);

            if (ids.has(id)) {
              return false;
            }

            ids.add(id);
            return true;
          })
          .sort(
            (a, b) =>
              obterTimestampEvento(b.created_at) -
              obterTimestampEvento(a.created_at)
          )
          .slice(0, 50);
      });
      setHistoryLoading(false);
      console.log(
        "[HISTORY] Events loaded:",
        data?.length ?? 0
      );
    }

    void carregarHistoricoReal();

    return () => {
      ativo = false;
    };
  }, [
    usuario?.id,
    lockerMembership?.locker_id,
    lockerMembership?.can_view_history,
  ]);

  useEffect(() => {
    const lockerId = lockerMembership?.locker_id;

    if (
      !usuario ||
      !supabase ||
      !lockerId ||
      lockerMembership?.can_view_history !== true
    ) {
      return;
    }

    const authClient = supabase;
    const channel = authClient
      .channel(`locker-events-${lockerId}`)
      .on(
        "postgres_changes",
        {
          event: "INSERT",
          schema: "public",
          table: "locker_events",
          filter: `locker_id=eq.${lockerId}`,
        },
        (payload) => {
          if (!lockerEventValido(payload.new)) {
            console.log(
              "[HISTORY] Ignored invalid realtime event"
            );
            return;
          }

          const novoEvento = payload.new;

          if (novoEvento.locker_id !== lockerId) {
            return;
          }

          console.log("[HISTORY] Realtime event received:", {
            id: novoEvento.id,
            type: novoEvento.event_type,
          });
          setEventos((atuais) => {
            if (
              atuais.some(
                (evento) =>
                  String(evento.id) ===
                  String(novoEvento.id)
              )
            ) {
              return atuais;
            }

            return [novoEvento, ...atuais].slice(0, 50);
          });
          setHistoryError(null);
        }
      )
      .subscribe((status) => {
        console.log(
          "[HISTORY] Realtime subscription:",
          status
        );
      });

    return () => {
      console.log("[HISTORY] Realtime removed");
      void authClient.removeChannel(channel);
    };
  }, [
    usuario?.id,
    lockerMembership?.locker_id,
    lockerMembership?.can_view_history,
  ]);

  async function prepararPin() {
    const disponivel = await SecureStore.isAvailableAsync();

    if (!disponivel) {
      return;
    }

    const pin = await SecureStore.getItemAsync("smartlocker_pin");

    if (!pin) {
      await SecureStore.setItemAsync(
        "smartlocker_pin",
        PIN_PADRAO
      );
    }
  }

  async function entrarComGoogle() {
    if (!supabaseConfigured || !supabase) {
      Alert.alert(
        "Configuração pendente",
        "Preencha as variáveis públicas do Supabase para entrar."
      );
      return;
    }

    setEntrandoComGoogle(true);

    try {
      const redirectTo = obterRedirectUrl();

      console.log("[AUTH] OAuth start:", {
        platform: Platform.OS,
        redirectTo,
      });

      const { data, error } =
        await supabase.auth.signInWithOAuth({
          provider: "google",
          options: {
            redirectTo,
            skipBrowserRedirect:
              Platform.OS !== "web",
            ...(Platform.OS !== "web"
              ? {
                  queryParams: {
                    prompt: "consent",
                  },
                }
              : {}),
          },
        });

      if (error) {
        throw error;
      }

      if (Platform.OS !== "web") {
        console.log(
          "[AUTH] OAuth URL created:",
          Boolean(data.url)
        );

        if (!data.url) {
          throw new Error(
            "O Supabase não retornou a URL de autenticação."
          );
        }

        console.log("[AUTH] Opening OAuth browser");

        const resultado =
          await WebBrowser.openAuthSessionAsync(
            data.url,
            CALLBACK_OAUTH_NATIVO,
            {
              showInRecents: true,
            }
          );

        console.log(
          "[AUTH] OAuth browser result:",
          resultado.type
        );

        if (resultado.type === "success") {
          await criarSessaoDaUrl(resultado.url);
        }
      }
    } catch (erro) {
      console.log("Falha no login Google:", erro);

      Alert.alert(
        "Erro no login",
        "Não foi possível entrar com o Google. Tente novamente."
      );
    } finally {
      setEntrandoComGoogle(false);
    }
  }

  async function sairDaConta() {
    setLockerMembership(null);
    setRealLocker(null);
    setLockerLoading(false);
    setLockerError(null);
    commandSendingRef.current = false;
    setCommandLoading(false);
    setCommandError(null);
    setComandoAtual(null);
    setEventos([]);
    setHistoryLoading(false);
    setHistoryError(null);
    setCarregandoSessao(true);

    const { error } = supabase
      ? await supabase.auth.signOut()
      : { error: null };

    setUsuario(null);
    setAbaAtiva("inicio");
    setModalPin(false);
    setPinDigitado("");
    setCarregandoSessao(false);

    if (error) {
      console.log("Falha ao encerrar sessão:", error.message);

      Alert.alert(
        "Erro ao sair",
        "A sessão local foi encerrada, mas ocorreu uma falha de comunicação."
      );
    }
  }

  /*
    ======================================================
    BIOMETRIA
    ======================================================
  */

  async function autenticarBiometria() {
    try {
      const hardware =
        await LocalAuthentication.hasHardwareAsync();

      if (!hardware) {
        Alert.alert(
          "Biometria indisponível",
          "Este dispositivo não possui biometria disponível."
        );

        return null;
      }

      const cadastrada =
        await LocalAuthentication.isEnrolledAsync();

      if (!cadastrada) {
        Alert.alert(
          "Biometria não configurada",
          "Cadastre uma digital ou reconhecimento facial no aparelho."
        );

        return null;
      }

      const tipos =
        await LocalAuthentication.supportedAuthenticationTypesAsync();

      const resultado =
        await LocalAuthentication.authenticateAsync({
          promptMessage: "Abrir SmartLocker",
          cancelLabel: "Cancelar",
          fallbackLabel: "Usar senha",
          biometricsSecurityLevel: "strong",
        });

      if (!resultado.success) {
        return null;
      }

      let metodo = "APP - BIOMETRIA";

      const possuiFace =
        tipos.includes(
          LocalAuthentication.AuthenticationType
            .FACIAL_RECOGNITION
        );

      const possuiDigital =
        tipos.includes(
          LocalAuthentication.AuthenticationType
            .FINGERPRINT
        );

      if (possuiFace && !possuiDigital) {
        metodo = "APP - FACE ID";
      }

      if (possuiDigital && !possuiFace) {
        metodo = "APP - DIGITAL";
      }

      return metodo;
    } catch (erro) {
      console.log(erro);

      Alert.alert(
        "Erro",
        "Não foi possível iniciar a autenticação biométrica."
      );

      return null;
    }
  }

  async function enviarComandoLocker(
    command: LockerCommand
  ) {
    if (commandSendingRef.current) {
      return;
    }

    console.log(`[COMMAND] Preparing ${command}`);
    setCommandError(null);

    if (!supabase || !lockerMembership || !realLocker) {
      const mensagem =
        "Não foi possível identificar o SmartLocker vinculado.";
      setCommandError(mensagem);
      Alert.alert("SmartLocker indisponível", mensagem);
      return;
    }

    if (command === "OPEN" && !lockerMembership.can_open) {
      const mensagem =
        "Você não possui permissão para abrir este SmartLocker.";
      setCommandError(mensagem);
      Alert.alert("Acesso não permitido", mensagem);
      return;
    }

    if (realLocker.id !== lockerMembership.locker_id) {
      const mensagem =
        "Os dados do SmartLocker estão inconsistentes. Recarregue o aplicativo.";
      setCommandError(mensagem);
      Alert.alert("SmartLocker indisponível", mensagem);
      return;
    }

    if (!lockerOnline) {
      const mensagem =
        "O SmartLocker está offline. Aguarde a conexão do dispositivo.";
      setCommandError(mensagem);
      Alert.alert("SmartLocker offline", mensagem);
      return;
    }

    if (command === "OPEN" && !realLocker.is_locked) {
      const mensagem = "O SmartLocker já está destravado.";
      setCommandError(mensagem);
      Alert.alert("SmartLocker destravado", mensagem);
      return;
    }

    if (command === "LOCK" && realLocker.is_locked) {
      const mensagem = "O SmartLocker já está travado.";
      setCommandError(mensagem);
      Alert.alert("SmartLocker travado", mensagem);
      return;
    }

    commandSendingRef.current = true;
    setCommandLoading(true);

    try {
      if (command === "OPEN") {
        const metodo = await autenticarBiometria();

        if (!metodo) {
          return;
        }
      }

      const {
        data: { session },
        error: sessionError,
      } = await supabase.auth.getSession();

      if (sessionError || !session) {
        console.log("[COMMAND] Session error:", {
          message:
            sessionError?.message ??
            "Sessão não encontrada",
        });
        const mensagem =
          "Sua sessão expirou. Entre novamente para continuar.";
        setCommandError(mensagem);
        Alert.alert("Sessão inválida", mensagem);
        return;
      }

      if (session.user.id !== usuario?.id) {
        const mensagem =
          "A sessão atual não corresponde ao usuário autorizado.";
        setCommandError(mensagem);
        Alert.alert("Sessão inválida", mensagem);
        return;
      }

      console.log("[COMMAND] Checking active commands");

      const {
        data: comandoAtivo,
        error: activeCommandError,
      } = await supabase
        .from("locker_commands")
        .select("id, command, status")
        .eq("locker_id", lockerMembership.locker_id)
        .in("command", ["OPEN", "LOCK"])
        .in("status", ["pending", "processing"])
        .limit(1)
        .maybeSingle<LockerCommandResumo>();

      if (activeCommandError) {
        console.log(
          "[COMMAND] Active command check error:",
          {
            code: activeCommandError.code,
            message: activeCommandError.message,
            details: activeCommandError.details,
          }
        );
        const mensagem =
          "Não foi possível verificar os comandos em andamento.";
        setCommandError(mensagem);
        Alert.alert("Erro ao enviar comando", mensagem);
        return;
      }

      if (comandoAtivo) {
        setComandoAtual(comandoAtivo);
        const mensagem = comandoAtivo.command === "OPEN"
          ? "Já existe um comando de abertura em andamento."
          : "Já existe um comando de fechamento em andamento.";
        setCommandError(mensagem);
        Alert.alert("Comando em andamento", mensagem);
        return;
      }

      console.log(`[COMMAND] Sending ${command}`);

      const { data: comandoCriado, error: insertError } =
        await supabase
          .from("locker_commands")
          .insert({
            locker_id: lockerMembership.locker_id,
            requested_by: session.user.id,
            command,
            status: "pending",
            source: "app",
          })
          .select("id, command, status")
          .single<LockerCommandResumo>();

      if (insertError) {
        console.log(`[COMMAND] ${command} error:`, {
          code: insertError.code,
          message: insertError.message,
          details: insertError.details,
        });
        const mensagem = command === "OPEN"
          ? "Não foi possível enviar o comando de abertura."
          : "Não foi possível enviar o comando para trancar.";
        setCommandError(mensagem);
        Alert.alert("Erro ao enviar comando", mensagem);
        return;
      }

      setComandoAtual(comandoCriado);
      setCommandError(null);

      console.log(`[COMMAND] ${command} created`);
      console.log(
        "[COMMAND] Command ID:",
        comandoCriado.id
      );
      console.log(
        "[COMMAND] Status:",
        comandoCriado.status
      );

      Alert.alert(
        "Comando enviado",
        command === "OPEN"
          ? "Comando de abertura enviado."
          : "Comando para trancar enviado."
      );
    } catch (erro) {
      console.log("[COMMAND] Unexpected error:", {
        message:
          erro instanceof Error
            ? erro.message
            : "Erro desconhecido",
      });
      const mensagem = command === "OPEN"
        ? "Não foi possível enviar o comando de abertura."
        : "Não foi possível enviar o comando para trancar.";
      setCommandError(mensagem);
      Alert.alert("Erro ao enviar comando", mensagem);
    } finally {
      commandSendingRef.current = false;
      setCommandLoading(false);
    }
  }

  /*
    ======================================================
    PIN
    ======================================================
  */

  async function confirmarPin() {
    const disponivel =
      await SecureStore.isAvailableAsync();

    let pinCorreto = PIN_PADRAO;

    if (disponivel) {
      pinCorreto =
        (await SecureStore.getItemAsync(
          "smartlocker_pin"
        )) ?? PIN_PADRAO;
    }

    if (pinDigitado === pinCorreto) {
      setPinDigitado("");
      setModalPin(false);

      await enviarComandoLocker("OPEN");

      return;
    }

    setPinDigitado("");

    Alert.alert(
      "Acesso negado",
      "PIN incorreto."
    );
  }

  const ultimoHeartbeat = realLocker?.last_seen
    ? new Date(realLocker.last_seen).getTime()
    : Number.NaN;
  const idadeHeartbeat = Number.isFinite(ultimoHeartbeat)
    ? Math.max(0, relogioHeartbeat - ultimoHeartbeat)
    : Number.POSITIVE_INFINITY;
  const lockerOnline = Boolean(
    realLocker?.is_online &&
      idadeHeartbeat < LIMITE_HEARTBEAT_MS
  );

  const estadoPrincipal = lockerLoading
    ? {
        titulo: "CONECTANDO AO SMARTLOCKER",
        destaque: "CARREGANDO",
        descricao: "Buscando o estado atual do dispositivo",
        icone: "⌛",
        cor: "#94A3B8",
        fundo: "#111820",
      }
    : !realLocker || !lockerOnline
      ? {
          titulo: "SMARTLOCKER OFFLINE",
          destaque: "OFFLINE",
          descricao:
            "Sem comunicação recente com o dispositivo",
          icone: "◌",
          cor: "#94A3B8",
          fundo: "#15191E",
        }
      : realLocker.alarm_active
        ? {
            titulo: "ALERTA ATIVO",
            destaque: "ALERTA ATIVO",
            descricao: "Atenção necessária no SmartLocker",
            icone: "⚠",
            cor: "#FF5757",
            fundo: "#241112",
          }
        : !realLocker.is_locked
          ? {
              titulo: "SMARTLOCKER DESTRAVADO",
              destaque: "DESTRAVADO",
              descricao: "SmartLocker destravado",
              icone: "🔓",
              cor: "#34D17B",
              fundo: "#0E2117",
            }
          : {
              titulo: "SMARTLOCKER TRAVADO",
              destaque: "TRAVADO",
              descricao: "SmartLocker protegido",
              icone: "🔒",
              cor: "#FF5D5D",
              fundo: "#201314",
            };

  const comandoEmAndamento = Boolean(
    comandoAtual &&
      (comandoAtual.status === "pending" ||
        comandoAtual.status === "processing")
  );
  const aguardandoEstadoReal = Boolean(
    comandoAtual?.status === "completed" &&
      ((comandoAtual.command === "OPEN" &&
        realLocker?.is_locked !== false) ||
        (comandoAtual.command === "LOCK" &&
          realLocker?.is_locked !== true))
  );
  const comandoPrincipal: LockerCommand =
    realLocker?.is_locked === false ? "LOCK" : "OPEN";
  const comandoVisual =
    comandoEmAndamento || aguardandoEstadoReal
      ? comandoAtual?.command ?? comandoPrincipal
      : comandoPrincipal;
  const comandoVisualEmProgresso =
    commandLoading ||
    comandoEmAndamento ||
    aguardandoEstadoReal;
  const botaoComandoDesabilitado =
    lockerLoading ||
    !realLocker ||
    !lockerOnline ||
    comandoVisualEmProgresso;

  if (carregandoSessao) {
    return (
      <SafeAreaView style={styles.container}>
        <StatusBar barStyle="light-content" />

        <View style={styles.loadingScreen}>
          <View style={styles.loginLockCircle}>
            <Text style={styles.loginLock}>🔒</Text>
          </View>

          <ActivityIndicator
            size="small"
            color="#21C768"
          />

          <Text style={styles.loadingText}>
            Verificando acesso...
          </Text>
        </View>
      </SafeAreaView>
    );
  }

  if (!usuario) {
    return (
      <SafeAreaView style={styles.container}>
        <StatusBar barStyle="light-content" />

        <ScrollView
          style={styles.loginPage}
          contentContainerStyle={styles.loginScroll}
          showsVerticalScrollIndicator={false}
        >
          <View style={styles.loginContent}>
            <View style={styles.loginBrand}>
              <View style={styles.loginLockCircle}>
                <Text style={styles.loginLock}>🔒</Text>
              </View>

              <Text style={styles.loginLogo}>
                SMART
                <Text style={styles.logoGreen}>
                  LOCKER
                </Text>
              </Text>

              <Text style={styles.loginTagline}>
                Controle inteligente{"\n"}
                de segurança
              </Text>
            </View>

            <View style={styles.loginCard}>
              <Text style={styles.loginCardTitle}>
                Bem-vindo
              </Text>

              <Text style={styles.loginCardText}>
                Entre com sua conta Google autorizada
                para continuar.
              </Text>

              <TouchableOpacity
                style={[
                  styles.googleButton,
                  entrandoComGoogle &&
                    styles.googleButtonDisabled,
                ]}
                onPress={entrarComGoogle}
                disabled={entrandoComGoogle}
                activeOpacity={0.85}
                accessibilityRole="button"
                accessibilityLabel="Continuar com Google"
              >
                <View style={styles.googleIconBox}>
                  <Text style={styles.googleIcon}>G</Text>
                </View>

                <Text style={styles.googleButtonText}>
                  {entrandoComGoogle
                    ? "Conectando..."
                    : "Continuar com Google"}
                </Text>
              </TouchableOpacity>

              <View style={styles.restrictedBox}>
                <Text style={styles.restrictedIcon}>🛡</Text>

                <View style={styles.restrictedContent}>
                  <Text style={styles.restrictedTitle}>
                    Acesso restrito
                  </Text>

                  <Text style={styles.restrictedText}>
                    Somente usuários autorizados podem
                    acessar o sistema.
                  </Text>
                </View>
              </View>
            </View>

            <View style={styles.protectedStatus}>
              <View style={styles.protectedDot} />
              <Text style={styles.protectedText}>
                Sistema protegido
              </Text>
            </View>
          </View>
        </ScrollView>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.container}>
      <StatusBar barStyle="light-content" />

      <View style={styles.appShell}>
        <ScrollView
          style={styles.mainScroll}
          contentContainerStyle={styles.scroll}
          showsVerticalScrollIndicator={false}
        >
          {abaAtiva === "inicio" && (
            <>
              <View style={styles.header}>
                <View>
                  <Text style={styles.logo}>
                    SMART
                    <Text style={styles.logoGreen}>
                      LOCKER
                    </Text>
                  </Text>

                  <Text style={styles.subtitulo}>
                    Segurança em tempo real
                  </Text>
                </View>

                <View style={styles.onlineBox}>
                  <View
                    style={[
                      styles.onlineDot,
                      {
                        backgroundColor: lockerOnline
                          ? "#21C768"
                          : "#68717A",
                      },
                    ]}
                  />

                  <Text style={styles.onlineText}>
                    {lockerOnline ? "Online" : "Offline"}
                  </Text>
                </View>
              </View>

              <View
                style={[
                  styles.cardPrincipal,
                  {
                    backgroundColor: estadoPrincipal.fundo,
                    borderColor: estadoPrincipal.cor,
                  },
                ]}
              >
                <View style={styles.heroTopRow}>
                  <Text style={styles.heroEyebrow}>
                    ESTADO ATUAL
                  </Text>
                  <View style={styles.liveStatusBadge}>
                    <View
                      style={[
                        styles.liveStatusDot,
                        { backgroundColor: estadoPrincipal.cor },
                      ]}
                    />
                    <Text style={styles.liveStatusText}>
                      TEMPO REAL
                    </Text>
                  </View>
                </View>

                <View
                  style={[
                    styles.statusIconCircle,
                    { borderColor: estadoPrincipal.cor },
                  ]}
                >
                  <Text style={styles.statusIcon}>
                    {estadoPrincipal.icone}
                  </Text>
                </View>

                <Text
                  style={[
                    styles.statusHighlight,
                    { color: estadoPrincipal.cor },
                  ]}
                >
                  {estadoPrincipal.destaque}
                </Text>
                <Text style={styles.statusTitle}>
                  {estadoPrincipal.titulo}
                </Text>
                <Text style={styles.statusDescription}>
                  {estadoPrincipal.descricao}
                </Text>

                {realLocker?.vibration_detected && (
                  <View style={styles.securityAlertRow}>
                    <View style={styles.securityAlertDot} />
                    <Text style={styles.securityAlertText}>
                      Vibração/impacto detectado
                    </Text>
                  </View>
                )}

                {realLocker?.buzzer_active && (
                  <View style={styles.securityAlertRow}>
                    <View style={styles.securityAlertDot} />
                    <Text style={styles.securityAlertText}>
                      Buzzer de segurança ativo
                    </Text>
                  </View>
                )}
              </View>

              <TouchableOpacity
                style={[
                  styles.realOpenButton,
                  comandoPrincipal === "LOCK" &&
                    styles.realLockButton,
                  botaoComandoDesabilitado &&
                    styles.realOpenButtonDisabled,
                ]}
                onPress={() =>
                  void enviarComandoLocker(comandoPrincipal)
                }
                disabled={botaoComandoDesabilitado}
                activeOpacity={0.84}
                accessibilityRole="button"
                accessibilityLabel={
                  comandoPrincipal === "OPEN"
                    ? "Enviar comando de abertura para o SmartLocker real"
                    : "Enviar comando para trancar o SmartLocker real"
                }
              >
                {comandoVisualEmProgresso ? (
                  <ActivityIndicator
                    size="small"
                    color="#041C0D"
                  />
                ) : (
                  <Text style={styles.realOpenButtonIcon}>
                    {comandoPrincipal === "OPEN" ? "🔓" : "🔒"}
                  </Text>
                )}
                <View style={styles.realOpenButtonContent}>
                  <Text style={styles.realOpenButtonText}>
                    {comandoVisualEmProgresso
                      ? comandoVisual === "OPEN"
                        ? "ABRINDO..."
                        : "TRANCANDO..."
                      : comandoPrincipal === "OPEN"
                        ? "ABRIR"
                        : "TRANCAR"}
                  </Text>
                  <Text style={styles.realOpenButtonSubtext}>
                    {!lockerOnline
                      ? "Aguardando conexão com o ESP32"
                      : comandoPrincipal === "OPEN"
                        ? "Autenticação biométrica obrigatória"
                        : "Fechamento seguro pelo aplicativo"}
                  </Text>
                </View>
              </TouchableOpacity>

              {commandError && (
                <View style={styles.commandFeedbackError}>
                  <Text style={styles.commandErrorText}>
                    {commandError}
                  </Text>
                </View>
              )}

              {comandoAtual && (
                <View
                  style={[
                    styles.commandFeedback,
                    comandoAtual.status === "failed" &&
                      styles.commandFeedbackFailed,
                  ]}
                >
                  <View style={styles.commandFeedbackHeader}>
                    <Text style={styles.commandFeedbackLabel}>
                      COMANDO {comandoAtual.command}
                    </Text>
                    <Text style={styles.commandFeedbackStatus}>
                      {comandoAtual.status.toUpperCase()}
                    </Text>
                  </View>
                  <Text style={styles.commandStatusText}>
                    {obterFeedbackComando(
                      comandoAtual.command,
                      comandoAtual.status
                    )}
                  </Text>
                </View>
              )}

              {realLocker?.is_locked !== false && (
                <TouchableOpacity
                  style={styles.botaoPin}
                  onPress={() => setModalPin(true)}
                  disabled={botaoComandoDesabilitado}
                >
                  <Text style={styles.botaoPinTexto}>
                    🔢 Abrir usando PIN
                  </Text>
                </TouchableOpacity>
              )}

              <View style={styles.card}>
                <View style={styles.detailsHeader}>
                  <View>
                    <Text style={styles.tituloCard}>
                      SMARTLOCKER REAL
                    </Text>
                    <Text style={styles.lockerSourceText}>
                      Estado sincronizado pelo ESP32
                    </Text>
                  </View>
                  <View style={styles.realtimePill}>
                    <Text style={styles.realtimePillText}>
                      SUPABASE
                    </Text>
                  </View>
                </View>

                {lockerLoading ? (
                  <View style={styles.lockerLoadingRow}>
                    <ActivityIndicator
                      size="small"
                      color="#21C768"
                    />
                    <Text style={styles.lockerLoadingText}>
                      Carregando SmartLocker...
                    </Text>
                  </View>
                ) : lockerError ? (
                  <Text style={styles.lockerErrorText}>
                    {lockerError}
                  </Text>
                ) : realLocker ? (
                  <>
                    <LinhaStatus
                      titulo="Dispositivo"
                      valor={realLocker.name}
                    />
                    <LinhaStatus
                      titulo="Status"
                      valor={lockerOnline ? "Online" : "Offline"}
                    />
                    <LinhaStatus
                      titulo="Trava"
                      valor={
                        realLocker.is_locked
                          ? "Travado"
                          : "Destravado"
                      }
                    />
                    <LinhaStatus
                      titulo="Segurança"
                      valor={
                        realLocker.alarm_active
                          ? "Alerta"
                          : "Normal"
                      }
                    />
                    <LinhaStatus
                      titulo="Vibração"
                      valor={
                        realLocker.vibration_detected
                          ? "Detectada"
                          : "Normal"
                      }
                    />
                    <LinhaStatus
                      titulo="Buzzer"
                      valor={
                        realLocker.buzzer_active
                          ? "Ativo"
                          : "Desligado"
                      }
                    />
                    <LinhaStatus
                      titulo="Última comunicação"
                      valor={formatarUltimaComunicacao(
                        realLocker.last_seen
                      )}
                    />
                    <Text style={styles.deviceIdText}>
                      ID do dispositivo: {realLocker.device_id}
                    </Text>
                  </>
                ) : (
                  <Text style={styles.lockerErrorText}>
                    Nenhum SmartLocker carregado.
                  </Text>
                )}
              </View>
            </>
          )}

          {abaAtiva === "historico" && (
            <>
              <CabecalhoTela
                titulo="Histórico"
                subtitulo="Eventos reais de segurança e acesso"
              />

              <View
                style={[
                  styles.card,
                  styles.cardSemMargem,
                ]}
              >
                <View style={styles.historyHeader}>
                  <View>
                    <Text style={styles.tituloCard}>
                      HISTÓRICO REAL
                    </Text>
                    <Text style={styles.historyCaption}>
                      Registros permanentes do SmartLocker
                    </Text>
                  </View>
                  <View style={styles.realtimePill}>
                    <Text style={styles.realtimePillText}>
                      REALTIME
                    </Text>
                  </View>
                </View>

                {historyLoading && (
                  <View style={styles.historyLoading}>
                    <ActivityIndicator
                      size="small"
                      color="#21C768"
                    />
                    <Text style={styles.historyLoadingText}>
                      Carregando eventos...
                    </Text>
                  </View>
                )}

                {historyError && (
                  <View style={styles.historyErrorBox}>
                    <Text style={styles.historyErrorText}>
                      {historyError}
                    </Text>
                  </View>
                )}

                {!historyLoading &&
                !historyError &&
                eventos.length === 0 ? (
                  <View style={styles.emptyState}>
                    <Text style={styles.emptyIcon}>◷</Text>
                    <Text style={styles.emptyTitle}>
                      Nenhum evento registrado
                    </Text>
                    <Text style={styles.descricaoCentralizada}>
                      Os eventos de segurança e acesso
                      aparecerão aqui.
                    </Text>
                  </View>
                ) : null}

                {eventos.map((evento) => {
                  const apresentacao =
                    obterApresentacaoEvento(evento);
                  const sensor = obterSensorEvento(evento);
                  const eventoAlerta =
                    apresentacao.variante === "alerta";
                  const eventoFalha =
                    apresentacao.variante === "falha";
                  const eventoSucesso =
                    apresentacao.variante === "sucesso";

                  return (
                    <View
                      key={evento.id}
                      style={[
                        styles.historyEventCard,
                        eventoAlerta &&
                          styles.historyEventAlert,
                        eventoFalha &&
                          styles.historyEventFailure,
                        eventoSucesso &&
                          styles.historyEventSuccess,
                      ]}
                    >
                      <View style={styles.historyEventTop}>
                        <View
                          style={[
                            styles.historyEventIcon,
                            eventoAlerta &&
                              styles.historyEventIconAlert,
                            eventoFalha &&
                              styles.historyEventIconFailure,
                            eventoSucesso &&
                              styles.historyEventIconSuccess,
                          ]}
                        >
                          <Text
                            style={styles.historyEventIconText}
                          >
                            {apresentacao.icone}
                          </Text>
                        </View>

                        <View style={styles.historyEventInfo}>
                          <Text
                            style={[
                              styles.historyEventTitle,
                              eventoAlerta &&
                                styles.historyEventTitleAlert,
                            ]}
                          >
                            {apresentacao.titulo}
                          </Text>
                          <Text
                            style={styles.historyEventSubtitle}
                          >
                            {apresentacao.subtitulo}
                          </Text>
                        </View>
                      </View>

                      {evento.message && (
                        <Text style={styles.historyEventMessage}>
                          {evento.message}
                        </Text>
                      )}

                      {sensor && (
                        <View style={styles.historySensorBadge}>
                          <Text style={styles.historySensorText}>
                            Sensor: {sensor}
                          </Text>
                        </View>
                      )}

                      <View style={styles.historyEventFooter}>
                        <Text style={styles.historyEventDate}>
                          {formatarDataEvento(evento.created_at)}
                        </Text>
                        {evento.source && (
                          <Text style={styles.historyEventSource}>
                            {formatarOrigemEvento(evento.source)}
                          </Text>
                        )}
                      </View>
                    </View>
                  );
                })}
              </View>
            </>
          )}

          {abaAtiva === "dispositivo" && (
            <>
              <CabecalhoTela
                titulo="Dispositivo"
                subtitulo="Informações do SmartLocker"
              />

              <View
                style={[
                  styles.card,
                  styles.cardSemMargem,
                  styles.deviceCard,
                ]}
              >
                <View style={styles.deviceHeader}>
                  <View style={styles.deviceIconBox}>
                    <Text style={styles.deviceIcon}>▣</Text>
                  </View>

                  <View style={styles.deviceHeaderText}>
                    <Text style={styles.deviceName}>
                      {realLocker?.name ?? "SmartLocker"}
                    </Text>
                    <Text style={styles.deviceCaption}>
                      {realLocker?.device_id ??
                        "Dispositivo não carregado"}
                    </Text>
                  </View>
                </View>

                <View style={styles.deviceStateRow}>
                  <Text style={styles.statusLabel}>
                    Estado
                  </Text>

                  <View style={styles.simulationBadge}>
                    <View
                      style={[
                        styles.onlineDot,
                        {
                          backgroundColor: lockerOnline
                            ? "#21C768"
                            : "#68717A",
                        },
                      ]}
                    />
                    <Text style={styles.simulationText}>
                      {lockerOnline ? "Online" : "Offline"}
                    </Text>
                  </View>
                </View>
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  CONECTIVIDADE
                </Text>

                <LinhaStatus
                  titulo="ESP32"
                  valor={lockerOnline ? "Conectado" : "Offline"}
                />
                <LinhaStatus
                  titulo="Último heartbeat"
                  valor={formatarUltimaComunicacao(
                    realLocker?.last_seen ?? null
                  )}
                />
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  COMPONENTES
                </Text>

                <LinhaStatus
                  titulo="Servo / trava"
                  valor={
                    realLocker
                      ? realLocker.is_locked
                        ? "Travado"
                        : "Destravado"
                      : "Indisponível"
                  }
                />
                <LinhaStatus
                  titulo="Sensor de vibração"
                  valor={
                    realLocker?.vibration_detected
                      ? "Impacto detectado"
                      : "Normal"
                  }
                />
                <LinhaStatus
                  titulo="Buzzer"
                  valor={
                    realLocker?.buzzer_active
                      ? "Ativo"
                      : "Desligado"
                  }
                />
                <LinhaStatus
                  titulo="Alarme"
                  valor={
                    realLocker?.alarm_active
                      ? "Ativo"
                      : "Normal"
                  }
                />
              </View>
            </>
          )}

          {abaAtiva === "configuracoes" && (
            <>
              <CabecalhoTela
                titulo="Configurações"
                subtitulo="Conta e segurança"
              />

              <View
                style={[
                  styles.card,
                  styles.cardSemMargem,
                ]}
              >
                <Text style={styles.tituloCard}>
                  CONTA
                </Text>

                <View style={styles.accountRow}>
                  <View style={styles.avatar}>
                    <Text style={styles.avatarText}>
                      {obterIniciais(usuario.name)}
                    </Text>
                  </View>

                  <View style={styles.accountInfo}>
                    <Text style={styles.accountName}>
                      {usuario.name}
                    </Text>
                    <Text style={styles.accountEmail}>
                      {usuario.email}
                    </Text>

                    <View style={styles.googleConnectedRow}>
                      <View
                        style={styles.googleConnectedDot}
                      />
                      <Text style={styles.googleConnectedText}>
                        Google conectado
                      </Text>
                    </View>
                  </View>
                </View>
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  SEGURANÇA
                </Text>

                <LinhaStatus
                  titulo="Biometria"
                  valor="Disponível"
                />
                <LinhaStatus titulo="PIN" valor="Configurado" />
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  SMARTLOCKER
                </Text>

                <LinhaStatus
                  titulo="Controle de alarme"
                  valor="Firmware ESP32"
                />
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  CONTA
                </Text>

                <TouchableOpacity
                  style={styles.logoutButton}
                  onPress={sairDaConta}
                  activeOpacity={0.82}
                  accessibilityRole="button"
                >
                  <Text style={styles.logoutButtonText}>
                    Sair da conta
                  </Text>
                </TouchableOpacity>
              </View>
            </>
          )}
        </ScrollView>

        <View style={styles.tabBar}>
          {ABAS.map((aba) => {
            const ativa = abaAtiva === aba.id;

            return (
              <TouchableOpacity
                key={aba.id}
                style={[
                  styles.tabButton,
                  ativa && styles.tabButtonActive,
                ]}
                onPress={() => setAbaAtiva(aba.id)}
                activeOpacity={0.78}
                accessibilityRole="button"
                accessibilityState={{ selected: ativa }}
              >
                <Text
                  style={[
                    styles.tabIcon,
                    ativa && styles.tabIconActive,
                  ]}
                >
                  {aba.icone}
                </Text>

                <Text
                  numberOfLines={1}
                  style={[
                    styles.tabLabel,
                    ativa && styles.tabLabelActive,
                  ]}
                >
                  {aba.rotulo}
                </Text>
              </TouchableOpacity>
            );
          })}
        </View>
      </View>

      {/* MODAL PIN */}

      <Modal
        visible={modalPin}
        transparent
        animationType="fade"
        onRequestClose={() => {
          setPinDigitado("");
          setModalPin(false);
        }}
      >
        <View style={styles.modalFundo}>
          <View style={styles.modal}>
            <Text style={styles.modalIcone}>
              🔐
            </Text>

            <Text style={styles.modalTitulo}>
              SmartLocker
            </Text>

            <Text style={styles.modalDescricao}>
              Digite o PIN para abrir
            </Text>

            <TextInput
              value={pinDigitado}
              onChangeText={(texto) =>
                setPinDigitado(
                  texto
                    .replace(/[^0-9]/g, "")
                    .slice(0, 8)
                )
              }
              keyboardType="number-pad"
              secureTextEntry
              placeholder="••••"
              placeholderTextColor="#52525b"
              style={styles.input}
              autoFocus
            />

            <TouchableOpacity
              style={styles.confirmar}
              onPress={confirmarPin}
            >
              <Text style={styles.confirmarTexto}>
                CONFIRMAR
              </Text>
            </TouchableOpacity>

            <TouchableOpacity
              onPress={() => {
                setPinDigitado("");
                setModalPin(false);
              }}
            >
              <Text style={styles.cancelar}>
                Cancelar
              </Text>
            </TouchableOpacity>

          </View>
        </View>
      </Modal>
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <SmartLockerApp />
    </SafeAreaProvider>
  );
}

function CabecalhoTela({
  titulo,
  subtitulo,
}: {
  titulo: string;
  subtitulo: string;
}) {
  return (
    <View style={styles.screenHeader}>
      <Text style={styles.screenTitle}>{titulo}</Text>
      <Text style={styles.screenSubtitle}>
        {subtitulo}
      </Text>
    </View>
  );
}

function LinhaStatus({
  titulo,
  valor,
}: {
  titulo: string;
  valor: string;
}) {
  return (
    <View style={styles.linhaStatus}>
      <Text style={styles.statusLabel}>
        {titulo}
      </Text>

      <Text style={styles.statusValue}>
        {valor}
      </Text>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: "#050708",
  },

  appShell: {
    flex: 1,
    width: "100%",
    maxWidth: 680,
    alignSelf: "center",
    backgroundColor: "#070A0C",
  },

  mainScroll: {
    flex: 1,
  },

  scroll: {
    width: "100%",
    paddingHorizontal: 20,
    paddingTop: 24,
    paddingBottom: 34,
  },

  /* ======================================================
     LOGIN
     ====================================================== */

  loginPage: {
    flex: 1,
    backgroundColor: "#050708",
  },

  loginScroll: {
    flexGrow: 1,
    justifyContent: "center",
    paddingHorizontal: 20,
    paddingVertical: 36,
  },

  loginContent: {
    width: "100%",
    maxWidth: 460,
    alignSelf: "center",
  },

  loadingScreen: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    padding: 24,
  },

  loadingText: {
    color: "#8A949B",
    fontSize: 13,
    fontWeight: "600",
    marginTop: 13,
  },

  loginBrand: {
    alignItems: "center",
    marginBottom: 32,
  },

  loginLockCircle: {
    width: 76,
    height: 76,
    borderRadius: 38,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
    backgroundColor: "#0C1511",
    borderWidth: 1,
    borderColor: "#1B4A30",
    ...Platform.select({
      web: { boxShadow: "0 8px 24px rgba(33, 199, 104, 0.16)" },
      default: {
        shadowColor: "#21C768",
        shadowOffset: { width: 0, height: 8 },
        shadowOpacity: 0.16,
        shadowRadius: 18,
        elevation: 5,
      },
    }),
  },

  loginLock: {
    fontSize: 34,
  },

  loginLogo: {
    color: "#F7FAF8",
    fontSize: 30,
    fontWeight: "900",
    letterSpacing: 1.5,
  },

  loginTagline: {
    color: "#98A29E",
    fontSize: 14,
    lineHeight: 21,
    textAlign: "center",
    marginTop: 11,
  },

  loginCard: {
    width: "100%",
    paddingHorizontal: 26,
    paddingVertical: 30,
    borderRadius: 28,
    backgroundColor: "#0D1215",
    borderWidth: 1,
    borderColor: "#1D2924",
    ...Platform.select({
      web: { boxShadow: "0 14px 38px rgba(0, 0, 0, 0.34)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 14 },
        shadowOpacity: 0.34,
        shadowRadius: 26,
        elevation: 10,
      },
    }),
  },

  loginCardTitle: {
    color: "#F7FAF8",
    fontSize: 22,
    fontWeight: "900",
    textAlign: "center",
  },

  loginCardText: {
    color: "#929C99",
    fontSize: 13,
    lineHeight: 20,
    textAlign: "center",
    marginTop: 9,
  },

  googleButton: {
    width: "100%",
    minHeight: 58,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    marginTop: 25,
    paddingHorizontal: 18,
    borderRadius: 17,
    backgroundColor: "#F8FAF9",
    borderColor: "#FFFFFF",
    borderWidth: 1,
    ...Platform.select({
      web: { boxShadow: "0 7px 18px rgba(0, 0, 0, 0.22)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 7 },
        shadowOpacity: 0.22,
        shadowRadius: 12,
        elevation: 4,
      },
    }),
  },

  googleButtonDisabled: {
    opacity: 0.65,
  },

  googleIconBox: {
    width: 28,
    height: 28,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 12,
    backgroundColor: "#FFFFFF",
    borderWidth: 1,
    borderColor: "#D7DBDE",
  },

  googleIcon: {
    color: "#1F6FEB",
    fontSize: 14,
    fontWeight: "900",
  },

  googleButtonText: {
    color: "#101512",
    fontSize: 14,
    fontWeight: "900",
  },

  restrictedBox: {
    flexDirection: "row",
    alignItems: "flex-start",
    marginTop: 22,
    padding: 16,
    borderRadius: 16,
    backgroundColor: "#090D0F",
    borderWidth: 1,
    borderColor: "#1A2520",
  },

  restrictedIcon: {
    fontSize: 18,
    marginRight: 11,
  },

  restrictedContent: {
    flex: 1,
  },

  restrictedTitle: {
    color: "#E5EAE7",
    fontSize: 12,
    fontWeight: "800",
  },

  restrictedText: {
    color: "#7F8985",
    fontSize: 11,
    lineHeight: 17,
    marginTop: 3,
  },

  protectedStatus: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    marginTop: 26,
  },

  protectedDot: {
    width: 7,
    height: 7,
    borderRadius: 4,
    marginRight: 8,
    backgroundColor: "#21C768",
  },

  protectedText: {
    color: "#687076",
    fontSize: 11,
    fontWeight: "600",
  },

  screenHeader: {
    marginBottom: 24,
  },

  screenTitle: {
    color: "#F5F7F8",
    fontSize: 27,
    fontWeight: "900",
    letterSpacing: 0.1,
  },

  screenSubtitle: {
    color: "#84908B",
    fontSize: 13,
    lineHeight: 19,
    marginTop: 5,
  },

  /* ======================================================
     CABEÇALHO
     ====================================================== */

  header: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 26,
  },

  logo: {
    color: "#F5F7F8",
    fontSize: 27,
    fontWeight: "900",
    letterSpacing: 0.5,
  },

  logoGreen: {
    color: "#21C768",
  },

  subtitulo: {
    color: "#84908B",
    fontSize: 12,
    marginTop: 3,
  },

  onlineBox: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 20,
    backgroundColor: "#0D1215",
    borderWidth: 1,
    borderColor: "#202B26",
  },

  onlineDot: {
    width: 7,
    height: 7,
    borderRadius: 10,
    backgroundColor: "#21C768",
    marginRight: 7,
  },

  onlineText: {
    color: "#B0BAB6",
    fontSize: 11,
    fontWeight: "600",
  },

  cardPrincipal: {
    width: "100%",
    borderRadius: 30,
    paddingVertical: 28,
    paddingHorizontal: 24,
    alignItems: "center",
    borderWidth: 1,
    ...Platform.select({
      web: { boxShadow: "0 14px 34px rgba(0, 0, 0, 0.3)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 14 },
        shadowOpacity: 0.3,
        shadowRadius: 24,
        elevation: 9,
      },
    }),
  },

  heroTopRow: {
    width: "100%",
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },

  heroEyebrow: {
    color: "#9AA49F",
    fontSize: 10,
    fontWeight: "900",
    letterSpacing: 1.5,
  },

  liveStatusBadge: {
    alignItems: "center",
    backgroundColor: "rgba(3, 7, 5, 0.52)",
    borderRadius: 20,
    flexDirection: "row",
    paddingHorizontal: 11,
    paddingVertical: 7,
  },

  liveStatusDot: {
    borderRadius: 4,
    height: 7,
    marginRight: 6,
    width: 7,
  },

  liveStatusText: {
    color: "#AAB2B9",
    fontSize: 9,
    fontWeight: "800",
    letterSpacing: 0.8,
  },

  statusIconCircle: {
    alignItems: "center",
    backgroundColor: "rgba(3, 7, 5, 0.42)",
    borderRadius: 48,
    borderWidth: 1,
    height: 88,
    justifyContent: "center",
    marginBottom: 18,
    marginTop: 26,
    width: 88,
  },

  statusIcon: {
    fontSize: 40,
  },

  statusHighlight: {
    fontSize: 12,
    fontWeight: "900",
    letterSpacing: 1.8,
  },

  statusTitle: {
    color: "#F8FAFC",
    fontSize: 22,
    fontWeight: "900",
    letterSpacing: 0.2,
    marginTop: 9,
    textAlign: "center",
  },

  statusDescription: {
    color: "#AAB3AF",
    fontSize: 13,
    lineHeight: 20,
    marginTop: 7,
    textAlign: "center",
  },

  securityAlertRow: {
    alignItems: "center",
    alignSelf: "stretch",
    backgroundColor: "rgba(255, 87, 87, 0.1)",
    borderRadius: 14,
    flexDirection: "row",
    marginTop: 12,
    paddingHorizontal: 15,
    paddingVertical: 12,
  },

  securityAlertDot: {
    backgroundColor: "#FF5757",
    borderRadius: 4,
    height: 8,
    marginRight: 10,
    width: 8,
  },

  securityAlertText: {
    color: "#FFB2B2",
    flex: 1,
    fontSize: 12,
    fontWeight: "700",
  },

  /* ======================================================
     BOTÃO PIN
     ====================================================== */

  botaoPin: {
    width: "100%",
    marginTop: 12,
    minHeight: 54,
    paddingVertical: 16,
    paddingHorizontal: 18,
    borderRadius: 18,
    alignItems: "center",
    backgroundColor: "#0D1215",
    borderWidth: 1,
    borderColor: "#243029",
  },

  botaoPinTexto: {
    color: "#EBF0ED",
    fontWeight: "700",
    fontSize: 13,
  },

  /* ======================================================
     CARDS SECUNDÁRIOS
     ====================================================== */

  card: {
    width: "100%",
    backgroundColor: "#0D1215",
    borderRadius: 23,
    padding: 20,
    marginTop: 18,
    borderWidth: 1,
    borderColor: "#1C2722",
    ...Platform.select({
      web: { boxShadow: "0 8px 22px rgba(0, 0, 0, 0.2)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 8 },
        shadowOpacity: 0.2,
        shadowRadius: 16,
        elevation: 4,
      },
    }),
  },

  cardSemMargem: {
    marginTop: 0,
  },

  tituloCard: {
    color: "#84908B",
    fontSize: 10,
    fontWeight: "900",
    letterSpacing: 1.6,
    marginBottom: 14,
  },

  descricao: {
    color: "#87918D",
    fontSize: 12,
    lineHeight: 19,
  },

  lockerSourceText: {
    color: "#42D47E",
    fontSize: 11,
    fontWeight: "700",
    marginBottom: 8,
  },

  lockerLoadingRow: {
    alignItems: "center",
    flexDirection: "row",
    paddingVertical: 12,
  },

  lockerLoadingText: {
    color: "#777E84",
    fontSize: 12,
    marginLeft: 10,
  },

  lockerErrorText: {
    color: "#F0A84B",
    fontSize: 12,
    lineHeight: 19,
    paddingVertical: 8,
  },

  realOpenButton: {
    alignItems: "center",
    backgroundColor: "#2DD477",
    borderRadius: 20,
    flexDirection: "row",
    justifyContent: "center",
    marginTop: 18,
    minHeight: 72,
    paddingHorizontal: 22,
    paddingVertical: 13,
    ...Platform.select({
      web: { boxShadow: "0 9px 22px rgba(33, 199, 104, 0.23)" },
      default: {
        shadowColor: "#21C768",
        shadowOffset: { width: 0, height: 9 },
        shadowOpacity: 0.23,
        shadowRadius: 16,
        elevation: 6,
      },
    }),
  },

  realLockButton: {
    backgroundColor: "#F2A93B",
    ...Platform.select({
      web: { boxShadow: "0 9px 22px rgba(242, 169, 59, 0.23)" },
      default: {
        shadowColor: "#F2A93B",
        shadowOffset: { width: 0, height: 9 },
        shadowOpacity: 0.23,
        shadowRadius: 16,
        elevation: 6,
      },
    }),
  },

  realOpenButtonDisabled: {
    backgroundColor: "#4B765A",
    ...Platform.select({
      web: { boxShadow: "none" },
      default: { shadowOpacity: 0, elevation: 0 },
    }),
  },

  realOpenButtonText: {
    color: "#031D0B",
    fontSize: 14,
    fontWeight: "900",
    letterSpacing: 0.3,
  },

  realOpenButtonIcon: {
    color: "#052410",
    fontSize: 24,
    marginRight: 13,
  },

  realOpenButtonContent: {
    alignItems: "flex-start",
    marginLeft: 10,
  },

  realOpenButtonSubtext: {
    color: "#0A5128",
    fontSize: 10,
    fontWeight: "700",
    marginTop: 3,
  },

  commandErrorText: {
    color: "#FFC26B",
    fontSize: 12,
    lineHeight: 18,
  },

  commandStatusText: {
    color: "#D5DADE",
    fontSize: 12,
    fontWeight: "700",
    marginTop: 6,
  },

  commandFeedbackError: {
    backgroundColor: "#251C0D",
    borderColor: "#6D4D18",
    borderRadius: 16,
    borderWidth: 1,
    marginTop: 12,
    paddingHorizontal: 15,
    paddingVertical: 13,
  },

  commandFeedback: {
    backgroundColor: "#101B15",
    borderColor: "#1E5734",
    borderRadius: 16,
    borderWidth: 1,
    marginTop: 12,
    paddingHorizontal: 15,
    paddingVertical: 13,
  },

  commandFeedbackFailed: {
    backgroundColor: "#241112",
    borderColor: "#713033",
  },

  commandFeedbackHeader: {
    alignItems: "center",
    flexDirection: "row",
    justifyContent: "space-between",
  },

  commandFeedbackLabel: {
    color: "#8A949C",
    fontSize: 9,
    fontWeight: "900",
    letterSpacing: 1.2,
  },

  commandFeedbackStatus: {
    color: "#41D47C",
    fontSize: 9,
    fontWeight: "900",
    letterSpacing: 0.8,
  },

  detailsHeader: {
    alignItems: "flex-start",
    flexDirection: "row",
    justifyContent: "space-between",
  },

  realtimePill: {
    backgroundColor: "#0D2B1A",
    borderColor: "#175A33",
    borderRadius: 14,
    borderWidth: 1,
    paddingHorizontal: 10,
    paddingVertical: 6,
  },

  realtimePillText: {
    color: "#45D880",
    fontSize: 8,
    fontWeight: "900",
    letterSpacing: 0.8,
  },

  deviceIdText: {
    color: "#626A71",
    fontSize: 9,
    lineHeight: 15,
    marginTop: 12,
  },

  /* ======================================================
     STATUS
     ====================================================== */

  linhaStatus: {
    minHeight: 50,
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    borderBottomWidth: 1,
    borderBottomColor: "#1B2521",
  },

  statusLabel: {
    color: "#929C98",
    fontSize: 12,
  },

  statusValue: {
    color: "#F4F7F5",
    fontSize: 12,
    fontWeight: "700",
    maxWidth: "60%",
    textAlign: "right",
  },

  /* ======================================================
     HISTÓRICO
     ====================================================== */

  historyHeader: {
    alignItems: "flex-start",
    flexDirection: "row",
    justifyContent: "space-between",
    marginBottom: 20,
  },

  historyCaption: {
    color: "#89938F",
    fontSize: 11,
    marginTop: -8,
  },

  historyLoading: {
    alignItems: "center",
    flexDirection: "row",
    justifyContent: "center",
    paddingVertical: 28,
  },

  historyLoadingText: {
    color: "#8A9299",
    fontSize: 12,
    marginLeft: 10,
  },

  historyErrorBox: {
    backgroundColor: "#241B0E",
    borderColor: "#65471A",
    borderRadius: 15,
    borderWidth: 1,
    marginBottom: 12,
    paddingHorizontal: 13,
    paddingVertical: 11,
  },

  historyErrorText: {
    color: "#F0B65E",
    fontSize: 11,
    lineHeight: 17,
  },

  historyEventCard: {
    backgroundColor: "#090D0F",
    borderColor: "#202B26",
    borderRadius: 19,
    borderWidth: 1,
    marginBottom: 13,
    padding: 17,
    ...Platform.select({
      web: { boxShadow: "0 6px 16px rgba(0, 0, 0, 0.18)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 6 },
        shadowOpacity: 0.18,
        shadowRadius: 12,
        elevation: 3,
      },
    }),
  },

  historyEventAlert: {
    backgroundColor: "#251012",
    borderColor: "#B83B42",
  },

  historyEventFailure: {
    backgroundColor: "#21160C",
    borderColor: "#8A5B20",
  },

  historyEventSuccess: {
    backgroundColor: "#0B1D12",
    borderColor: "#227A42",
  },

  historyEventTop: {
    alignItems: "center",
    flexDirection: "row",
  },

  historyEventIcon: {
    alignItems: "center",
    backgroundColor: "#20262B",
    borderRadius: 14,
    height: 44,
    justifyContent: "center",
    marginRight: 13,
    width: 44,
  },

  historyEventIconAlert: {
    backgroundColor: "#4A171A",
  },

  historyEventIconFailure: {
    backgroundColor: "#453019",
  },

  historyEventIconSuccess: {
    backgroundColor: "#123B22",
  },

  historyEventIconText: {
    color: "#F4F6F7",
    fontSize: 18,
    fontWeight: "900",
  },

  historyEventInfo: {
    flex: 1,
  },

  historyEventTitle: {
    color: "#ECEFF1",
    fontSize: 14,
    fontWeight: "800",
  },

  historyEventTitleAlert: {
    color: "#FF6B70",
    letterSpacing: 0.4,
  },

  historyEventSubtitle: {
    color: "#9AA39F",
    fontSize: 11,
    lineHeight: 17,
    marginTop: 3,
  },

  historyEventMessage: {
    color: "#D2D8D4",
    fontSize: 12,
    lineHeight: 19,
    marginTop: 14,
  },

  historySensorBadge: {
    alignSelf: "flex-start",
    backgroundColor: "rgba(255, 87, 87, 0.12)",
    borderRadius: 10,
    marginTop: 10,
    paddingHorizontal: 9,
    paddingVertical: 5,
  },

  historySensorText: {
    color: "#FF9A9D",
    fontSize: 10,
    fontWeight: "700",
  },

  historyEventFooter: {
    alignItems: "center",
    borderTopColor: "rgba(255, 255, 255, 0.06)",
    borderTopWidth: 1,
    flexDirection: "row",
    justifyContent: "space-between",
    marginTop: 13,
    paddingTop: 10,
  },

  historyEventDate: {
    color: "#717A81",
    fontSize: 10,
    fontWeight: "600",
  },

  historyEventSource: {
    color: "#596168",
    fontSize: 9,
    textTransform: "uppercase",
  },

  emptyState: {
    alignItems: "center",
    paddingHorizontal: 20,
    paddingVertical: 40,
  },

  emptyIcon: {
    color: "#4B5751",
    fontSize: 38,
    marginBottom: 12,
  },

  emptyTitle: {
    color: "#E2E8E4",
    fontSize: 15,
    fontWeight: "800",
  },

  descricaoCentralizada: {
    color: "#87918D",
    fontSize: 12,
    lineHeight: 19,
    textAlign: "center",
    marginTop: 5,
  },

  /* ======================================================
     DISPOSITIVO E CONTA
     ====================================================== */

  deviceCard: {
    padding: 22,
  },

  deviceHeader: {
    flexDirection: "row",
    alignItems: "center",
  },

  deviceIconBox: {
    width: 52,
    height: 52,
    borderRadius: 17,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 14,
    backgroundColor: "#0C2D1A",
    borderWidth: 1,
    borderColor: "#175F34",
  },

  deviceIcon: {
    color: "#21C768",
    fontSize: 24,
    fontWeight: "900",
  },

  deviceHeaderText: {
    flex: 1,
  },

  deviceName: {
    color: "#F0F2F3",
    fontSize: 16,
    fontWeight: "800",
  },

  deviceCaption: {
    color: "#828C87",
    fontSize: 11,
    marginTop: 3,
  },

  deviceStateRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    marginTop: 21,
    paddingTop: 19,
    borderTopWidth: 1,
    borderTopColor: "#1B2521",
  },

  simulationBadge: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 16,
    backgroundColor: "#0D2718",
  },

  simulationText: {
    color: "#76DA9E",
    fontSize: 10,
    fontWeight: "700",
  },

  accountRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingVertical: 6,
  },

  avatar: {
    width: 52,
    height: 52,
    borderRadius: 26,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 14,
    backgroundColor: "#123420",
    borderWidth: 1,
    borderColor: "#1B6A3A",
  },

  avatarText: {
    color: "#69DA96",
    fontSize: 13,
    fontWeight: "900",
  },

  accountInfo: {
    flex: 1,
  },

  accountName: {
    color: "#F0F2F3",
    fontSize: 15,
    fontWeight: "800",
  },

  accountEmail: {
    color: "#848E89",
    fontSize: 11,
    marginTop: 4,
  },

  googleConnectedRow: {
    flexDirection: "row",
    alignItems: "center",
    marginTop: 7,
  },

  googleConnectedDot: {
    width: 6,
    height: 6,
    borderRadius: 3,
    marginRight: 6,
    backgroundColor: "#21C768",
  },

  googleConnectedText: {
    color: "#68C98D",
    fontSize: 10,
    fontWeight: "700",
  },

  logoutButton: {
    width: "100%",
    minHeight: 52,
    alignItems: "center",
    justifyContent: "center",
    borderRadius: 16,
    backgroundColor: "#251012",
    borderWidth: 1,
    borderColor: "#713136",
  },

  logoutButtonText: {
    color: "#F08A8A",
    fontSize: 13,
    fontWeight: "800",
  },

  /* ======================================================
     NAVEGAÇÃO INFERIOR
     ====================================================== */

  tabBar: {
    minHeight: 72,
    flexDirection: "row",
    alignItems: "stretch",
    marginHorizontal: 12,
    marginBottom: 10,
    paddingHorizontal: 8,
    paddingVertical: 8,
    backgroundColor: "#0C1113",
    borderWidth: 1,
    borderColor: "#202C26",
    borderRadius: 22,
    ...Platform.select({
      web: { boxShadow: "0 10px 28px rgba(0, 0, 0, 0.34)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 10 },
        shadowOpacity: 0.34,
        shadowRadius: 20,
        elevation: 10,
      },
    }),
  },

  tabButton: {
    flex: 1,
    minWidth: 0,
    alignItems: "center",
    justifyContent: "center",
    borderRadius: 16,
    paddingHorizontal: 2,
  },

  tabButtonActive: {
    backgroundColor: "#10291A",
  },

  tabIcon: {
    color: "#6F7974",
    fontSize: 21,
    fontWeight: "700",
    lineHeight: 22,
  },

  tabIconActive: {
    color: "#21C768",
  },

  tabLabel: {
    color: "#737D78",
    fontSize: 9,
    fontWeight: "700",
    marginTop: 3,
  },

  tabLabelActive: {
    color: "#A9EFC4",
  },

  /* ======================================================
     MODAL PIN
     ====================================================== */

  modalFundo: {
    flex: 1,
    justifyContent: "center",
    alignItems: "center",
    backgroundColor: "rgba(1, 4, 3, 0.88)",
    padding: 22,
  },

  modal: {
    width: "100%",
    maxWidth: 390,
    backgroundColor: "#0D1215",
    borderRadius: 28,
    paddingHorizontal: 26,
    paddingVertical: 30,
    alignItems: "center",
    borderWidth: 1,
    borderColor: "#26332C",
    ...Platform.select({
      web: { boxShadow: "0 18px 44px rgba(0, 0, 0, 0.5)" },
      default: {
        shadowColor: "#000000",
        shadowOffset: { width: 0, height: 18 },
        shadowOpacity: 0.5,
        shadowRadius: 30,
        elevation: 14,
      },
    }),
  },

  modalIcone: {
    fontSize: 40,
  },

  modalTitulo: {
    color: "#F7F8F9",
    fontSize: 20,
    fontWeight: "900",
    marginTop: 12,
  },

  modalDescricao: {
    color: "#838A90",
    fontSize: 12,
    marginTop: 5,
  },

  input: {
    width: "100%",
    marginTop: 25,
    height: 64,
    backgroundColor: "#06090A",
    borderWidth: 1,
    borderColor: "#2B3B32",
    borderRadius: 17,
    color: "#FFFFFF",
    fontSize: 26,
    letterSpacing: 12,
    textAlign: "center",
    paddingHorizontal: 15,
  },

  confirmar: {
    width: "100%",
    marginTop: 15,
    minHeight: 52,
    paddingVertical: 15,
    borderRadius: 16,
    alignItems: "center",
    backgroundColor: "#2DD477",
    ...Platform.select({
      web: { boxShadow: "0 7px 18px rgba(33, 199, 104, 0.2)" },
      default: {
        shadowColor: "#21C768",
        shadowOffset: { width: 0, height: 7 },
        shadowOpacity: 0.2,
        shadowRadius: 12,
        elevation: 5,
      },
    }),
  },

  confirmarTexto: {
    color: "#041C0D",
    fontWeight: "900",
    fontSize: 13,
    letterSpacing: 0.5,
  },

  cancelar: {
    color: "#888F95",
    fontSize: 12,
    marginTop: 18,
  },

});
