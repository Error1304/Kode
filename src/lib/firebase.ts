import { initializeApp } from 'firebase/app';
import {
  browserLocalPersistence,
  getAuth,
  GoogleAuthProvider,
  setPersistence,
  signInWithPopup,
  signInWithRedirect,
  signOut,
} from 'firebase/auth';
import { getFirestore, doc, getDocFromServer } from 'firebase/firestore';
import firebaseConfig from '../../firebase-applet-config.json';

const app = initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const db = getFirestore(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.addScope("email");
googleProvider.setCustomParameters({ prompt: 'select_account' });

const POPUP_FALLBACK_CODES = new Set([
  'auth/popup-blocked',
  'auth/cancelled-popup-request',
  'auth/operation-not-supported-in-this-environment',
]);

// Connection Test
async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'system', 'ping'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('permission-denied')) {
        // Expected if ping doesn't exist but connection works
        console.log("Firebase Connected: Security Rules Active.");
    } else if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error("Please check your Firebase configuration: Client Offline.");
    }
  }
}
testConnection();

export const signInWithGoogle = async () => {
  await setPersistence(auth, browserLocalPersistence);

  try {
    await signInWithPopup(auth, googleProvider);
    return 'popup';
  } catch (error: any) {
    if (error?.code && POPUP_FALLBACK_CODES.has(error.code)) {
      await signInWithRedirect(auth, googleProvider);
      return 'redirect';
    }
    throw error;
  }
};

export const logout = () => signOut(auth);
