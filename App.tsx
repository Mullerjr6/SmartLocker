import React, { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Modal,
  Platform,
  SafeAreaView,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from "react-native";

import { makeRedirectUri } from "expo-auth-session";
import * as QueryParams from "expo-auth-session/build/QueryParams";
import * as Linking from "expo-linking";
import * as LocalAuthentication from "expo-local-authentication";
import * as SecureStore from "expo-secure-store";
import * as WebBrowser from "expo-web-browser";
import type { Session } from "@supabase/supabase-js";

import {
  supabase,
  supabaseConfigured,
} from "./src/lib/supabase";

WebBrowser.maybeCompleteAuthSession();

type Evento = {
  id: number;
  titulo: string;
  detalhe: string;
  hora: string;
};

type Aba =
  | "inicio"
  | "historico"
  | "dispositivo"
  | "configuracoes";

type Usuario = {
  name: string;
  email: string;
};

type UsuarioAutorizado = {
  email: string;
  name: string | null;
  active: boolean;
};

const TEMPO_ALERTA = 30;
const TEMPO_DESTRAVADO = 10;
const PIN_PADRAO = "1234";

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
    return makeRedirectUri();
  }

  const deepLink = Linking.createURL("", {
    scheme: "smartlocker",
  });

  return makeRedirectUri({
    scheme: "smartlocker",
    native: deepLink,
  });
}

async function criarSessaoDaUrl(url: string) {
  if (!supabase) {
    throw new Error("Supabase não configurado.");
  }

  const { params, errorCode } =
    QueryParams.getQueryParams(url);

  if (errorCode) {
    throw new Error(errorCode);
  }

  const accessToken = params.access_token;
  const refreshToken = params.refresh_token;

  if (!accessToken || !refreshToken) {
    throw new Error(
      "A autenticação não retornou uma sessão válida."
    );
  }

  const { error } = await supabase.auth.setSession({
    access_token: accessToken,
    refresh_token: refreshToken,
  });

  if (error) {
    throw error;
  }
}

async function buscarUsuarioAutorizado(
  session: Session
): Promise<Usuario | null> {
  if (!supabase) {
    return null;
  }

  const emailGoogle = session.user.email
    ?.trim()
    .toLowerCase();

  if (!emailGoogle) {
    return null;
  }

  const { data, error } = await supabase
    .from("authorized_users")
    .select("email, name, active")
    .eq("email", emailGoogle)
    .maybeSingle<UsuarioAutorizado>();

  if (error || !data || data.active !== true) {
    if (error) {
      console.log(
        "Falha ao consultar authorized_users:",
        error.message
      );
    }

    return null;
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
    name: nomeTabela || nomeGoogle,
    email: data.email || emailGoogle,
  };
}

function obterIniciais(nome: string) {
  return nome
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((parte) => parte.charAt(0).toUpperCase())
    .join("") || "SL";
}

export default function App() {
  const [usuario, setUsuario] =
    useState<Usuario | null>(null);
  const [carregandoSessao, setCarregandoSessao] =
    useState(true);
  const [entrandoComGoogle, setEntrandoComGoogle] =
    useState(false);
  const [abaAtiva, setAbaAtiva] =
    useState<Aba>("inicio");

  const [travaDestravada, setTravaDestravada] = useState(false);
  const [portaAberta, setPortaAberta] = useState(false);

  const [segundosAberta, setSegundosAberta] = useState(0);
  const [alertaAtivo, setAlertaAtivo] = useState(false);

  const [modalPin, setModalPin] = useState(false);
  const [pinDigitado, setPinDigitado] = useState("");

  const [ultimoAcesso, setUltimoAcesso] = useState("Nenhum");

  const [eventos, setEventos] = useState<Evento[]>([]);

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

    async function verificarSessao(
      session: Session | null
    ) {
      if (!session) {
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

      tokenEmValidacao = session.access_token;

      if (ativo) {
        setCarregandoSessao(true);
      }

      const usuarioAutorizado =
        await buscarUsuarioAutorizado(session);

      if (!ativo) {
        return;
      }

      if (!usuarioAutorizado) {
        await authClient.auth.signOut();

        if (ativo) {
          setUsuario(null);
          setCarregandoSessao(false);

          Alert.alert(
            "Acesso não autorizado",
            "Esta conta Google não possui acesso ativo ao SmartLocker."
          );
        }

        return;
      }

      setUsuario(usuarioAutorizado);
      setAbaAtiva("inicio");
      setCarregandoSessao(false);
    }

    void authClient.auth.getSession().then(
      ({ data, error }) => {
        if (!ativo) {
          return;
        }

        if (error) {
          console.log(
            "Falha ao recuperar sessão:",
            error.message
          );
          setUsuario(null);
          setCarregandoSessao(false);
          return;
        }

        void verificarSessao(data.session);
      }
    );

    const {
      data: { subscription },
    } = authClient.auth.onAuthStateChange(
      (event, session) => {
        if (event === "SIGNED_OUT") {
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
          event === "USER_UPDATED"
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

  function registrarEvento(
    titulo: string,
    detalhe: string
  ) {
    const evento: Evento = {
      id: Date.now() + Math.random(),
      titulo,
      detalhe,
      hora: new Date().toLocaleTimeString("pt-BR", {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      }),
    };

    setEventos((atual) => [
      evento,
      ...atual,
    ].slice(0, 20));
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
      const { data, error } =
        await supabase.auth.signInWithOAuth({
          provider: "google",
          options: {
            redirectTo,
            skipBrowserRedirect:
              Platform.OS !== "web",
          },
        });

      if (error) {
        throw error;
      }

      if (Platform.OS !== "web") {
        if (!data.url) {
          throw new Error(
            "O Supabase não retornou a URL de autenticação."
          );
        }

        const resultado =
          await WebBrowser.openAuthSessionAsync(
            data.url,
            redirectTo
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
    CONTADOR DA PORTA ABERTA
    ======================================================
  */

  useEffect(() => {
    if (!portaAberta) {
      setSegundosAberta(0);
      setAlertaAtivo(false);
      return;
    }

    const intervalo = setInterval(() => {
      setSegundosAberta((atual) => atual + 1);
    }, 1000);

    return () => clearInterval(intervalo);
  }, [portaAberta]);

  useEffect(() => {
    if (
      portaAberta &&
      segundosAberta === TEMPO_ALERTA
    ) {
      setAlertaAtivo(true);

      registrarEvento(
        "ALERTA",
        "Porta aberta por muito tempo"
      );
    }
  }, [segundosAberta, portaAberta]);

  /*
    ======================================================
    SE DESTRAVAR E NÃO ABRIR
    ======================================================
  */

  useEffect(() => {
    if (!travaDestravada) {
      return;
    }

    if (portaAberta) {
      return;
    }

    const timeout = setTimeout(() => {
      setTravaDestravada(false);

      registrarEvento(
        "Cofre travado",
        "Tempo para abertura expirou"
      );
    }, TEMPO_DESTRAVADO * 1000);

    return () => clearTimeout(timeout);
  }, [travaDestravada, portaAberta]);

  /*
    ======================================================
    ABERTURA
    ======================================================
  */

  function liberarCofre(metodo: string) {
    if (travaDestravada) {
      Alert.alert(
        "SmartLocker",
        "O cofre já está destravado."
      );

      return;
    }

    setTravaDestravada(true);
    setUltimoAcesso(metodo);

    registrarEvento(
      "Acesso autorizado",
      metodo
    );

    Alert.alert(
      "Acesso liberado",
      "Cofre destravado. Abra a porta."
    );
  }

  /*
    ======================================================
    BIOMETRIA
    ======================================================
  */

  async function abrirComBiometria() {
    try {
      const hardware =
        await LocalAuthentication.hasHardwareAsync();

      if (!hardware) {
        Alert.alert(
          "Biometria indisponível",
          "Este dispositivo não possui biometria disponível."
        );

        return;
      }

      const cadastrada =
        await LocalAuthentication.isEnrolledAsync();

      if (!cadastrada) {
        Alert.alert(
          "Biometria não configurada",
          "Cadastre uma digital ou reconhecimento facial no aparelho."
        );

        return;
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
        registrarEvento(
          "Acesso cancelado",
          "Biometria não confirmada"
        );

        return;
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

      liberarCofre(metodo);
    } catch (erro) {
      console.log(erro);

      Alert.alert(
        "Erro",
        "Não foi possível iniciar a autenticação biométrica."
      );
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

      liberarCofre("APP - PIN");

      return;
    }

    registrarEvento(
      "Acesso negado",
      "PIN incorreto"
    );

    setPinDigitado("");

    Alert.alert(
      "Acesso negado",
      "PIN incorreto."
    );
  }

  /*
    ======================================================
    SENSOR MAGNÉTICO SIMULADO
    ======================================================
  */

  function abrirPorta() {
    if (!travaDestravada) {
      registrarEvento(
        "Tentativa bloqueada",
        "Porta tentou abrir com trava fechada"
      );

      Alert.alert(
        "Cofre travado",
        "Autorize a abertura antes de abrir a porta."
      );

      return;
    }

    if (portaAberta) {
      return;
    }

    setPortaAberta(true);

    registrarEvento(
      "Porta aberta",
      "Sensor magnético"
    );
  }

  function fecharPorta() {
    if (!portaAberta) {
      return;
    }

    setPortaAberta(false);

    registrarEvento(
      "Porta fechada",
      "Sensor magnético"
    );

    /*
      O servo permanece aberto até
      a porta realmente estar fechada.
    */

    setTimeout(() => {
      setTravaDestravada(false);

      registrarEvento(
        "Trava automática",
        "Servo retornou para posição fechada"
      );
    }, 500);
  }

  /*
    ======================================================
    LEDS
    ======================================================
  */

  const ledVerde =
    !portaAberta &&
    !travaDestravada &&
    !alertaAtivo;

  const ledVermelho =
    portaAberta || alertaAtivo;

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
        {/* CABEÇALHO */}

        <View style={styles.header}>
          <View>
            <Text style={styles.logo}>
              SMART
              <Text style={styles.logoGreen}>
                LOCKER
              </Text>
            </Text>

            <Text style={styles.subtitulo}>
              Cofre inteligente
            </Text>
          </View>

          <View style={styles.onlineBox}>
            <View style={styles.onlineDot} />

            <Text style={styles.onlineText}>
              Simulado
            </Text>
          </View>
        </View>

        {/* STATUS */}

        <View style={styles.cardPrincipal}>
          <Text style={styles.lock}>
            {travaDestravada ? "🔓" : "🔒"}
          </Text>

          <Text style={styles.status}>
            {travaDestravada
              ? "COFRE DESTRAVADO"
              : "COFRE SEGURO"}
          </Text>

          <Text style={styles.statusPorta}>
            {portaAberta
              ? "Porta aberta"
              : "Porta fechada"}
          </Text>

          {/* LEDS */}

          <View style={styles.leds}>
            <View style={styles.ledItem}>
              <View
                style={[
                  styles.led,
                  {
                    backgroundColor: ledVerde
                      ? "#22c55e"
                      : "#18351f",
                  },
                ]}
              />

              <Text style={styles.ledTexto}>
                Seguro
              </Text>
            </View>

            <View style={styles.ledItem}>
              <View
                style={[
                  styles.led,
                  {
                    backgroundColor: ledVermelho
                      ? "#ef4444"
                      : "#451a1a",
                  },
                ]}
              />

              <Text style={styles.ledTexto}>
                Alerta
              </Text>
            </View>
          </View>

          {/* PORTA ABERTA */}

          {portaAberta && (
            <View
              style={[
                styles.alertaPorta,
                alertaAtivo &&
                  styles.alertaPortaCritico,
              ]}
            >
              <Text style={styles.alertaTitulo}>
                🚪 PORTA ABERTA
              </Text>

              <Text style={styles.contador}>
                {segundosAberta}s
              </Text>

              {!alertaAtivo ? (
                <Text style={styles.alertaDescricao}>
                  Buzzer em{" "}
                  {Math.max(
                    TEMPO_ALERTA -
                      segundosAberta,
                    0
                  )}
                  s
                </Text>
              ) : (
                <>
                  <Text style={styles.buzzer}>
                    🔊 BIP! BIP! BIP!
                  </Text>

                  <Text style={styles.alertaVermelho}>
                    LED VERMELHO ATIVO
                  </Text>
                </>
              )}
            </View>
          )}
        </View>

        {/* BIOMETRIA */}

        <TouchableOpacity
          style={[
            styles.botaoAbrir,
            travaDestravada &&
              styles.botaoDesativado,
          ]}
          onPress={abrirComBiometria}
          disabled={travaDestravada}
        >
          <Text style={styles.botaoIcone}>
            🔐
          </Text>

          <View>
            <Text style={styles.botaoTitulo}>
              ABRIR COFRE
            </Text>

            <Text style={styles.botaoSubtitulo}>
              Face ID ou digital
            </Text>
          </View>
        </TouchableOpacity>

        {/* PIN */}

        <TouchableOpacity
          style={styles.botaoPin}
          onPress={() => setModalPin(true)}
        >
          <Text style={styles.botaoPinTexto}>
            🔢 Abrir usando PIN
          </Text>
        </TouchableOpacity>

        {/* SIMULADOR */}

        <View style={styles.card}>
          <Text style={styles.tituloCard}>
            SIMULAÇÃO DO SENSOR
          </Text>

          <Text style={styles.descricao}>
            Estes botões serão removidos quando
            conectarmos o ESP32.
          </Text>

          <View style={styles.botoesSensor}>
            <TouchableOpacity
              style={styles.botaoAbrirPorta}
              onPress={abrirPorta}
            >
              <Text style={styles.botaoSensorTexto}>
                🚪 Abrir porta
              </Text>
            </TouchableOpacity>

            <TouchableOpacity
              style={styles.botaoFecharPorta}
              onPress={fecharPorta}
            >
              <Text style={styles.botaoSensorTexto}>
                🚪 Fechar porta
              </Text>
            </TouchableOpacity>
          </View>
        </View>

        {/* STATUS DETALHADO */}

        <View style={styles.card}>
          <Text style={styles.tituloCard}>
            STATUS
          </Text>

          <LinhaStatus
            titulo="Trava"
            valor={
              travaDestravada
                ? "Destravada"
                : "Travada"
            }
          />

          <LinhaStatus
            titulo="Porta"
            valor={
              portaAberta
                ? "Aberta"
                : "Fechada"
            }
          />

          <LinhaStatus
            titulo="LED verde"
            valor={
              ledVerde
                ? "Ligado"
                : "Desligado"
            }
          />

          <LinhaStatus
            titulo="LED vermelho"
            valor={
              ledVermelho
                ? "Ligado"
                : "Desligado"
            }
          />

          <LinhaStatus
            titulo="Último acesso"
            valor={ultimoAcesso}
          />
        </View>
            </>
          )}

          {abaAtiva === "historico" && (
            <>
              <CabecalhoTela
                titulo="Histórico"
                subtitulo="Eventos desta sessão"
              />

              <View
                style={[
                  styles.card,
                  styles.cardSemMargem,
                ]}
              >
                <Text style={styles.tituloCard}>
                  REGISTROS
                </Text>

                {eventos.length === 0 ? (
                  <View style={styles.emptyState}>
                    <Text style={styles.emptyIcon}>◷</Text>
                    <Text style={styles.emptyTitle}>
                      Nenhum evento ainda
                    </Text>
                    <Text style={styles.descricaoCentralizada}>
                      As atividades do SmartLocker
                      aparecerão aqui.
                    </Text>
                  </View>
                ) : (
                  eventos.map((evento) => (
                    <View
                      key={evento.id}
                      style={styles.evento}
                    >
                      <View style={styles.eventoMarcador} />

                      <View style={styles.eventoInfo}>
                        <Text style={styles.eventoTitulo}>
                          {evento.titulo}
                        </Text>

                        <Text style={styles.eventoDetalhe}>
                          {evento.detalhe}
                        </Text>
                      </View>

                      <Text style={styles.eventoHora}>
                        {evento.hora}
                      </Text>
                    </View>
                  ))
                )}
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
                      SmartLocker Principal
                    </Text>
                    <Text style={styles.deviceCaption}>
                      Unidade de demonstração
                    </Text>
                  </View>
                </View>

                <View style={styles.deviceStateRow}>
                  <Text style={styles.statusLabel}>
                    Estado
                  </Text>

                  <View style={styles.simulationBadge}>
                    <View style={styles.onlineDot} />
                    <Text style={styles.simulationText}>
                      Modo simulação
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
                  valor="Não conectado"
                />
                <LinhaStatus
                  titulo="Wi-Fi"
                  valor="Aguardando integração"
                />
              </View>

              <View style={styles.card}>
                <Text style={styles.tituloCard}>
                  COMPONENTES
                </Text>

                <LinhaStatus
                  titulo="Sensor magnético"
                  valor="Simulado"
                />
                <LinhaStatus titulo="Servo" valor="Simulado" />
                <LinhaStatus titulo="Buzzer" valor="Simulado" />
                <LinhaStatus
                  titulo="LED verde"
                  valor="Simulado"
                />
                <LinhaStatus
                  titulo="LED vermelho"
                  valor="Simulado"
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
                  titulo="Alerta de porta"
                  valor={`${TEMPO_ALERTA} segundos`}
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

            <Text style={styles.pinTeste}>
              PIN inicial: 1234
            </Text>
          </View>
        </View>
      </Modal>
    </SafeAreaView>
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
    backgroundColor: "#080A0C",
  },

  appShell: {
    flex: 1,
    width: "100%",
    maxWidth: 620,
    alignSelf: "center",
    backgroundColor: "#080A0C",
  },

  mainScroll: {
    flex: 1,
  },

  scroll: {
    width: "100%",
    paddingHorizontal: 18,
    paddingTop: 20,
    paddingBottom: 24,
  },

  /* ======================================================
     LOGIN
     ====================================================== */

  loginPage: {
    flex: 1,
  },

  loginScroll: {
    flexGrow: 1,
    justifyContent: "center",
    paddingHorizontal: 22,
    paddingVertical: 30,
  },

  loginContent: {
    width: "100%",
    maxWidth: 500,
    alignSelf: "center",
  },

  loadingScreen: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    padding: 24,
  },

  loadingText: {
    color: "#777E84",
    fontSize: 12,
    fontWeight: "600",
    marginTop: 13,
  },

  loginBrand: {
    alignItems: "center",
    marginBottom: 28,
  },

  loginLockCircle: {
    width: 66,
    height: 66,
    borderRadius: 33,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 17,
    backgroundColor: "#101316",
    borderWidth: 1,
    borderColor: "#20252A",
  },

  loginLock: {
    fontSize: 31,
  },

  loginLogo: {
    color: "#F5F7F8",
    fontSize: 29,
    fontWeight: "900",
    letterSpacing: 1.2,
  },

  loginTagline: {
    color: "#8B9298",
    fontSize: 15,
    lineHeight: 22,
    textAlign: "center",
    marginTop: 10,
  },

  loginCard: {
    width: "100%",
    paddingHorizontal: 24,
    paddingVertical: 28,
    borderRadius: 24,
    backgroundColor: "#101316",
    borderWidth: 1,
    borderColor: "#20252A",
  },

  loginCardTitle: {
    color: "#F5F7F8",
    fontSize: 21,
    fontWeight: "800",
    textAlign: "center",
  },

  loginCardText: {
    color: "#8C939A",
    fontSize: 13,
    lineHeight: 20,
    textAlign: "center",
    marginTop: 8,
  },

  googleButton: {
    width: "100%",
    minHeight: 54,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    marginTop: 23,
    paddingHorizontal: 16,
    borderRadius: 14,
    backgroundColor: "#F4F6F7",
  },

  googleButtonDisabled: {
    opacity: 0.65,
  },

  googleIconBox: {
    width: 26,
    height: 26,
    borderRadius: 13,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 11,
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
    color: "#15191C",
    fontSize: 14,
    fontWeight: "800",
  },

  restrictedBox: {
    flexDirection: "row",
    alignItems: "flex-start",
    marginTop: 20,
    padding: 15,
    borderRadius: 14,
    backgroundColor: "#0B0E10",
    borderWidth: 1,
    borderColor: "#1B2024",
  },

  restrictedIcon: {
    fontSize: 18,
    marginRight: 11,
  },

  restrictedContent: {
    flex: 1,
  },

  restrictedTitle: {
    color: "#DDE1E4",
    fontSize: 12,
    fontWeight: "800",
  },

  restrictedText: {
    color: "#747B81",
    fontSize: 11,
    lineHeight: 17,
    marginTop: 3,
  },

  protectedStatus: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    marginTop: 24,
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
    marginBottom: 22,
  },

  screenTitle: {
    color: "#F5F7F8",
    fontSize: 25,
    fontWeight: "900",
    letterSpacing: 0.2,
  },

  screenSubtitle: {
    color: "#71777D",
    fontSize: 12,
    marginTop: 4,
  },

  /* ======================================================
     CABEÇALHO
     ====================================================== */

  header: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    marginBottom: 24,
  },

  logo: {
    color: "#F5F7F8",
    fontSize: 25,
    fontWeight: "900",
    letterSpacing: 0.5,
  },

  logoGreen: {
    color: "#21C768",
  },

  subtitulo: {
    color: "#71777D",
    fontSize: 12,
    marginTop: 3,
  },

  onlineBox: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 11,
    paddingVertical: 7,
    borderRadius: 20,
    backgroundColor: "#111417",
    borderWidth: 1,
    borderColor: "#202429",
  },

  onlineDot: {
    width: 7,
    height: 7,
    borderRadius: 10,
    backgroundColor: "#21C768",
    marginRight: 7,
  },

  onlineText: {
    color: "#A7ADB3",
    fontSize: 11,
    fontWeight: "600",
  },

  /* ======================================================
     CARD PRINCIPAL DO COFRE
     ====================================================== */

  cardPrincipal: {
    width: "100%",
    backgroundColor: "#101316",
    borderRadius: 26,
    paddingVertical: 30,
    paddingHorizontal: 22,
    alignItems: "center",
    borderWidth: 1,
    borderColor: "#20252A",
  },

  lock: {
    fontSize: 65,
    marginBottom: 6,
  },

  status: {
    color: "#F8FAFC",
    fontSize: 20,
    fontWeight: "900",
    letterSpacing: 0.5,
    marginTop: 4,
  },

  statusPorta: {
    color: "#8C939A",
    fontSize: 14,
    marginTop: 5,
  },

  /* ======================================================
     LEDS
     ====================================================== */

  leds: {
    flexDirection: "row",
    justifyContent: "center",
    alignItems: "center",
    marginTop: 24,
    backgroundColor: "#0B0E10",
    borderRadius: 16,
    paddingVertical: 12,
    paddingHorizontal: 22,
    borderWidth: 1,
    borderColor: "#1B2024",
  },

  ledItem: {
    flexDirection: "row",
    alignItems: "center",
    marginHorizontal: 16,
  },

  led: {
    width: 11,
    height: 11,
    borderRadius: 10,
    marginRight: 7,
  },

  ledTexto: {
    color: "#979DA3",
    fontSize: 11,
    fontWeight: "600",
  },

  /* ======================================================
     ALERTA DA PORTA
     ====================================================== */

  alertaPorta: {
    width: "100%",
    marginTop: 22,
    paddingVertical: 17,
    paddingHorizontal: 18,
    borderRadius: 18,
    backgroundColor: "#251B09",
    borderWidth: 1,
    borderColor: "#9A6A13",
    alignItems: "center",
  },

  alertaPortaCritico: {
    backgroundColor: "#260D0D",
    borderColor: "#B63838",
  },

  alertaTitulo: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "900",
    letterSpacing: 0.4,
  },

  contador: {
    color: "#FFFFFF",
    fontSize: 38,
    fontWeight: "900",
    marginTop: 7,
    marginBottom: 2,
  },

  alertaDescricao: {
    color: "#E6B33C",
    fontSize: 12,
    fontWeight: "600",
  },

  buzzer: {
    color: "#FF6868",
    fontSize: 14,
    fontWeight: "900",
    marginTop: 3,
  },

  alertaVermelho: {
    color: "#FF4D4D",
    fontSize: 11,
    fontWeight: "800",
    marginTop: 7,
  },

  /* ======================================================
     BOTÃO PRINCIPAL
     ====================================================== */

  botaoAbrir: {
    width: "100%",
    marginTop: 18,
    minHeight: 72,
    borderRadius: 20,
    paddingHorizontal: 22,
    backgroundColor: "#21C768",
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
  },

  botaoDesativado: {
    backgroundColor: "#255436",
  },

  botaoIcone: {
    fontSize: 27,
    marginRight: 14,
  },

  botaoTitulo: {
    color: "#041C0D",
    fontWeight: "900",
    fontSize: 16,
    letterSpacing: 0.3,
  },

  botaoSubtitulo: {
    color: "#0C512A",
    fontSize: 11,
    marginTop: 1,
    fontWeight: "600",
  },

  /* ======================================================
     BOTÃO PIN
     ====================================================== */

  botaoPin: {
    width: "100%",
    marginTop: 10,
    paddingVertical: 16,
    paddingHorizontal: 18,
    borderRadius: 16,
    alignItems: "center",
    backgroundColor: "#111417",
    borderWidth: 1,
    borderColor: "#252B30",
  },

  botaoPinTexto: {
    color: "#E8EAEC",
    fontWeight: "700",
    fontSize: 13,
  },

  /* ======================================================
     CARDS SECUNDÁRIOS
     ====================================================== */

  card: {
    width: "100%",
    backgroundColor: "#101316",
    borderRadius: 20,
    padding: 18,
    marginTop: 16,
    borderWidth: 1,
    borderColor: "#20252A",
  },

  cardSemMargem: {
    marginTop: 0,
  },

  tituloCard: {
    color: "#727980",
    fontSize: 10,
    fontWeight: "900",
    letterSpacing: 1.6,
    marginBottom: 13,
  },

  descricao: {
    color: "#777E84",
    fontSize: 12,
    lineHeight: 19,
  },

  /* ======================================================
     SIMULAÇÃO DO SENSOR
     ====================================================== */

  botoesSensor: {
    flexDirection: "row",
    marginTop: 15,
  },

  botaoAbrirPorta: {
    flex: 1,
    backgroundColor: "#351313",
    borderWidth: 1,
    borderColor: "#612323",
    paddingVertical: 14,
    paddingHorizontal: 8,
    borderRadius: 13,
    alignItems: "center",
    marginRight: 5,
  },

  botaoFecharPorta: {
    flex: 1,
    backgroundColor: "#0E2E1C",
    borderWidth: 1,
    borderColor: "#175F34",
    paddingVertical: 14,
    paddingHorizontal: 8,
    borderRadius: 13,
    alignItems: "center",
    marginLeft: 5,
  },

  botaoSensorTexto: {
    color: "#F4F5F6",
    fontWeight: "700",
    fontSize: 12,
  },

  /* ======================================================
     STATUS
     ====================================================== */

  linhaStatus: {
    minHeight: 46,
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
    borderBottomWidth: 1,
    borderBottomColor: "#1D2226",
  },

  statusLabel: {
    color: "#858C92",
    fontSize: 12,
  },

  statusValue: {
    color: "#F1F3F4",
    fontSize: 12,
    fontWeight: "700",
    maxWidth: "60%",
    textAlign: "right",
  },

  /* ======================================================
     HISTÓRICO
     ====================================================== */

  evento: {
    minHeight: 66,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    borderBottomWidth: 1,
    borderBottomColor: "#1C2125",
    paddingVertical: 10,
  },

  eventoMarcador: {
    width: 7,
    height: 7,
    borderRadius: 4,
    marginRight: 11,
    backgroundColor: "#21C768",
  },

  eventoInfo: {
    flex: 1,
    paddingRight: 10,
  },

  eventoTitulo: {
    color: "#ECEEEF",
    fontSize: 12,
    fontWeight: "700",
  },

  eventoDetalhe: {
    color: "#676E74",
    fontSize: 11,
    marginTop: 3,
  },

  eventoHora: {
    color: "#555C62",
    fontSize: 10,
    fontWeight: "500",
  },

  emptyState: {
    alignItems: "center",
    paddingHorizontal: 20,
    paddingVertical: 34,
  },

  emptyIcon: {
    color: "#3E464C",
    fontSize: 36,
    marginBottom: 12,
  },

  emptyTitle: {
    color: "#D9DDE0",
    fontSize: 14,
    fontWeight: "800",
  },

  descricaoCentralizada: {
    color: "#777E84",
    fontSize: 12,
    lineHeight: 19,
    textAlign: "center",
    marginTop: 5,
  },

  /* ======================================================
     DISPOSITIVO E CONTA
     ====================================================== */

  deviceCard: {
    padding: 20,
  },

  deviceHeader: {
    flexDirection: "row",
    alignItems: "center",
  },

  deviceIconBox: {
    width: 48,
    height: 48,
    borderRadius: 15,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 13,
    backgroundColor: "#0D2B19",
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
    fontSize: 15,
    fontWeight: "800",
  },

  deviceCaption: {
    color: "#6F767C",
    fontSize: 11,
    marginTop: 3,
  },

  deviceStateRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    marginTop: 19,
    paddingTop: 17,
    borderTopWidth: 1,
    borderTopColor: "#1D2226",
  },

  simulationBadge: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 14,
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
    paddingVertical: 4,
  },

  avatar: {
    width: 48,
    height: 48,
    borderRadius: 24,
    alignItems: "center",
    justifyContent: "center",
    marginRight: 13,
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
    fontSize: 14,
    fontWeight: "800",
  },

  accountEmail: {
    color: "#747B81",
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
    minHeight: 48,
    alignItems: "center",
    justifyContent: "center",
    borderRadius: 13,
    backgroundColor: "#261111",
    borderWidth: 1,
    borderColor: "#5E2525",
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
    width: "100%",
    minHeight: 69,
    flexDirection: "row",
    alignItems: "stretch",
    paddingHorizontal: 8,
    paddingVertical: 7,
    backgroundColor: "#0D1012",
    borderTopWidth: 1,
    borderTopColor: "#20252A",
  },

  tabButton: {
    flex: 1,
    minWidth: 0,
    alignItems: "center",
    justifyContent: "center",
    borderRadius: 13,
    paddingHorizontal: 2,
  },

  tabButtonActive: {
    backgroundColor: "#11271A",
  },

  tabIcon: {
    color: "#656D73",
    fontSize: 20,
    fontWeight: "700",
    lineHeight: 22,
  },

  tabIconActive: {
    color: "#21C768",
  },

  tabLabel: {
    color: "#656D73",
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
    backgroundColor: "rgba(0,0,0,0.82)",
    padding: 22,
  },

  modal: {
    width: "100%",
    maxWidth: 390,
    backgroundColor: "#111417",
    borderRadius: 25,
    paddingHorizontal: 24,
    paddingVertical: 28,
    alignItems: "center",
    borderWidth: 1,
    borderColor: "#292F34",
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
    marginTop: 24,
    height: 62,
    backgroundColor: "#080A0C",
    borderWidth: 1,
    borderColor: "#2B3136",
    borderRadius: 15,
    color: "#FFFFFF",
    fontSize: 26,
    letterSpacing: 12,
    textAlign: "center",
    paddingHorizontal: 15,
  },

  confirmar: {
    width: "100%",
    marginTop: 15,
    paddingVertical: 15,
    borderRadius: 14,
    alignItems: "center",
    backgroundColor: "#21C768",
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

  pinTeste: {
    color: "#454B50",
    fontSize: 10,
    marginTop: 18,
  },
});
