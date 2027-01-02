package life.android.security

import android.content.Intent
import android.net.Uri
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import life.android.ui.theme.LifeTheme

@Composable
internal fun SecurityGate(activity: ComponentActivity, session: SecuritySession, state: SecurityState) {
    val scope = rememberCoroutineScope()
    var pairing by remember { mutableStateOf("") }
    var retrying by remember { mutableStateOf(false) }
    val retry: () -> Unit = {
        retrying = true
        scope.launch {
            try { session.resume() } finally { retrying = false }
        }
    }
    LifeTheme {
        Surface {
            Column(
                Modifier.safeDrawingPadding().fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text("Life · Бүртгэлийн хамгаалалт", style = MaterialTheme.typography.headlineMedium)
                when {
                    retrying || state is SecurityState.Checking -> {
                        Text("Баталгаажуулж байна.")
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                    }
                    state is SecurityState.Unavailable -> {
                        Text(state.message)
                        Button(onClick = retry) { Text("Дахин шалгах") }
                        TextButton(onClick = { activity.finishAndRemoveTask() }) { Text("Гарах") }
                    }
                    state is SecurityState.Locked -> {
                        Text(state.message)
                        if (state.googleAccountDenied) {
                            Text("Life түгжээтэй байна. Зөвшөөрөгдсөн Google хаяг байхгүй бол аппыг устгана уу.")
                        }
                        OutlinedTextField(pairing, { if (it.trim().length <= 43) pairing = it.trim() },
                            label = { Text("Google холбох код (анхны бүртгэлд)") }, singleLine = true,
                            visualTransformation = PasswordVisualTransformation())
                        Button(onClick = {
                            val code = pairing.trim()
                            pairing = ""
                            scope.launch { session.verifyGoogle(activity, code) }
                        }) { Text("Google хаяг сонгох") }
                        if (!state.googleAccountDenied && remember(state) { session.hasRefresh() }) {
                            TextButton(onClick = retry) { Text("Дахин шалгах") }
                        }
                        TextButton(onClick = { scope.launch { session.signOut() } }) { Text("Төхөөрөмжийн сессээс гарах") }
                        TextButton(onClick = {
                            activity.startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${activity.packageName}")))
                        }) { Text("Апп устгах") }
                        TextButton(onClick = { activity.finishAndRemoveTask() }) { Text("Гарах") }
                    }
                    state is SecurityState.GoogleVerified -> {
                        Text("Google хаяг баталгаажлаа. 3 минутын дотор Life бүртгэлээр нэвтэрнэ үү.")
                        state.message?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                        SignInForm { password, key, code ->
                            scope.launch { session.signIn(password, key, code) }
                        }
                        TextButton(onClick = { scope.launch { session.chooseAnother() } }) { Text("Өөр Google хаяг сонгох") }
                    }
                }
            }
        }
    }
}

@Composable
private fun SignInForm(submit: (String, String, String) -> Unit) {
    // Keep edits only for this form's lifetime, never in saved instance state.
    var password by remember { mutableStateOf("") }
    var secretKey by remember { mutableStateOf("") }
    var device by remember { mutableStateOf("") }
    var invalid by remember { mutableStateOf<SignInField?>(null) }
    SecretField(password, { password = it.take(1025); invalid = null }, "Нууц үг", invalid == SignInField.PASSWORD)
    SecretField(secretKey, { secretKey = it.take(128); invalid = null }, "Secret Key", invalid == SignInField.SECRET_KEY)
    SecretField(device, { device = it.take(128); invalid = null }, "Төхөөрөмж зөвшөөрөх код", invalid == SignInField.DEVICE_CODE)
    Text("Life Issuer → Төхөөрөмж нэмэх → Android хэсгээс нэг удаагийн код авна. Код 5 минут хүчинтэй.",
        style = MaterialTheme.typography.bodySmall)
    invalid?.let { Text(it.hint, color = MaterialTheme.colorScheme.error) }
    Button(onClick = {
        invalid = submitSignIn(password, secretKey, device, submit)
        if (invalid == null) {
            password = ""
            secretKey = ""
            device = ""
        }
    }) { Text("Нэвтрэх") }
}

@Composable
private fun SecretField(value: String, onChange: (String) -> Unit, label: String, invalid: Boolean) {
    OutlinedTextField(value, onChange, label = { Text(label) }, singleLine = true, isError = invalid,
        visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
}
