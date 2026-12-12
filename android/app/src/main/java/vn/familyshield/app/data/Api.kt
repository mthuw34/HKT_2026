package vn.familyshield.app.data

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import retrofit2.http.Body
import retrofit2.http.POST

val WireJson = Json { ignoreUnknownKeys = true; encodeDefaults = true }
@Serializable data class PhoneRequest(val phone: String)
@Serializable data class OtpRequest(val request_id: String, val otp: String, val device_id: String)
@Serializable data class OtpResponse(val request_id: String)
@Serializable data class RefreshRequest(val refresh_token: String)
@Serializable data class Tokens(val access_token: String, val refresh_token: String, val expires_in: Long)
@Serializable data class ContactSignals(val style_deviation: Double = 0.0, val unusual_hour: Boolean = false, val account_name_mismatch: Boolean = false, val refuses_call: Boolean = false)
@Serializable data class AnalyzeRequest(
 val event_id: String, val source: String, val sender: String, val sender_type: String,
 val sender_in_contacts: Boolean, val text_masked: String, val image_base64: String? = null,
 val contact_signals: ContactSignals = ContactSignals(), val received_at: String, val answers: List<Answer> = emptyList()
)
@Serializable data class QuestionOption(val id: String, val label: String, val risk_delta: Int, val sets: List<String> = emptyList())
@Serializable data class Question(val id: String, val text: String, val why: String, val options: List<QuestionOption>)
@Serializable data class Answer(val question_id: String, val option_id: String, val risk_delta: Int, val sets: List<String> = emptyList())
@Serializable enum class Level { RED, YELLOW, GREEN }
@Serializable data class Evidence(val type: String, val value: String, val finding: String)
@Serializable data class Reference(val title: String, val url: String)
@Serializable data class Verdict(
 val event_id: String, val level: Level, val score: Int, val scenario_id: String? = null,
 val scenario_vi: String? = null, val hacked_contact_suspected: Boolean,
 val reasons: List<String>, val next_steps_predicted: List<String>, val advice: List<String>,
 val evidence: List<Evidence>, val sources: List<Reference>,
 val unavailable_checks: List<String> = emptyList(), val analyzed_by: String, val ml_probability: Double? = null,
 val questions: List<Question> = emptyList(), val answered: Int = 0,
 // Stored locally in verdictJson; old records decode with these defaults.
 val answers: List<Answer> = emptyList(), val answer_labels: List<String> = emptyList(),
 val signals: Map<String, Boolean> = emptyMap(), val hard_rule_fired: Boolean = false,
 val previous_level: Level? = null
)
interface Api {
 @POST("v1/auth/request-otp") suspend fun requestOtp(@Body request: PhoneRequest): OtpResponse
 @POST("v1/auth/verify-otp") suspend fun verifyOtp(@Body request: OtpRequest): Tokens
 @POST("v1/auth/refresh") suspend fun refresh(@Body request: RefreshRequest): Tokens
 @POST("v1/analyze") suspend fun analyze(@Body request: AnalyzeRequest): Verdict
}
