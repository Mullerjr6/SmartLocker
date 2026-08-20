import { AppState, Platform } from "react-native";
import AsyncStorage from "@react-native-async-storage/async-storage";
import {
  createClient,
  processLock,
  type SupabaseClient,
} from "@supabase/supabase-js";
import "react-native-url-polyfill/auto";

const supabaseUrl =
  process.env.EXPO_PUBLIC_SUPABASE_URL?.trim();
const supabasePublishableKey =
  process.env.EXPO_PUBLIC_SUPABASE_PUBLISHABLE_KEY?.trim();

export const supabaseConfigured = Boolean(
  supabaseUrl && supabasePublishableKey
);

export const supabase: SupabaseClient | null =
  supabaseConfigured
    ? createClient(
        supabaseUrl!,
        supabasePublishableKey!,
        {
          auth: {
            ...(Platform.OS !== "web"
              ? { storage: AsyncStorage }
              : {}),
            autoRefreshToken: true,
            persistSession: true,
            detectSessionInUrl:
              Platform.OS === "web",
            flowType: "pkce",
            lock: processLock,
          },
        }
      )
    : null;

// Mantém a renovação automática ativa somente enquanto o app nativo
// está em primeiro plano. No web, o navegador gerencia esse ciclo.
if (Platform.OS !== "web" && supabase) {
  AppState.addEventListener("change", (state) => {
    if (state === "active") {
      supabase.auth.startAutoRefresh();
    } else {
      supabase.auth.stopAutoRefresh();
    }
  });
}
