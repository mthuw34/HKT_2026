package vn.familyshield.app.domain

import java.io.File
import kotlinx.serialization.json.*
import org.junit.Assert.*
import org.junit.Test

class ScamModelTest {
 private fun file(path: String) = listOf(File(path), File("app/$path"), File("android/app/$path")).first { it.isFile }
 private val metadata = file("src/main/assets/scam_model.json").readText(Charsets.UTF_8)
 private val bytes = file("src/main/assets/scam_model.bin").readBytes()
 private val model = ScamModel.load(bytes, metadata)
 @Test fun backendVectorsMatchExactly() {
  val vectors = Json.parseToJsonElement(file("src/test/resources/featurizer_vectors.json").readText(Charsets.UTF_8)).jsonArray
  assertTrue(vectors.isNotEmpty())
  for (element in vectors) {
   val vector = element.jsonObject
   val text = vector.getValue("text").jsonPrimitive.content
   assertEquals(text, vector.getValue("normalized").jsonPrimitive.content, ScamModel.normalize(text))
   assertEquals(text, vector.getValue("indices").jsonArray.map { it.jsonPrimitive.int }, ScamModel.featureIndices(text))
   assertTrue(text, kotlin.math.abs(vector.getValue("probability").jsonPrimitive.double - model.probability(text)) < 1e-4)
  }
 }
 @Test fun shapeMetaFeaturesMatchBackend() {
  assertEquals(2, ScamModel.VERSION)
  assertEquals(2, Json.parseToJsonElement(metadata).jsonObject.getValue("featurizer_version").jsonPrimitive.int)
  assertEquals(listOf("m:title2", "m:upper0", "m:tld:me", "m:acc0", "m:len0"),
   ScamModel.metaFeatures("Tai Khoan Moi Nhan Loc LH ebmld.kejda.me"))
 }
 @Test fun emojiOnlyStillHasMetaFeatures() {
  assertEquals(listOf("m:acc0", "m:len0"), ScamModel.metaFeatures("\uD83E\uDD16 !!!"))
  assertTrue(ScamModel.featureIndices("\uD83E\uDD16 !!!").isNotEmpty())
 }
 @Test fun invalidMetadataAndBinaryAreRejected() {
  for (invalid in listOf(metadata.replace("\"featurizer_version\": 2", "\"featurizer_version\": 1"), metadata.replace("262144", "1"))) {
   try { ScamModel.load(bytes, invalid); fail("Expected incompatible model to fail") }
   catch (expected: IllegalArgumentException) { assertTrue(expected.message.orEmpty().isNotBlank()) }
  }
  try { ScamModel.load(ByteArray(0), metadata); fail("Expected truncated weights to fail") }
  catch (expected: IllegalArgumentException) { assertTrue(expected.message.orEmpty().contains("size")) }
 }
}
