package ch.bbw.pr.tresorbackend.controller;

import ch.bbw.pr.tresorbackend.model.Secret;
import ch.bbw.pr.tresorbackend.model.NewSecret;
import ch.bbw.pr.tresorbackend.model.EncryptCredentials;
import ch.bbw.pr.tresorbackend.model.User;
import ch.bbw.pr.tresorbackend.service.SecretService;
import ch.bbw.pr.tresorbackend.service.UserService;
import ch.bbw.pr.tresorbackend.util.EncryptUtil;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import jakarta.validation.Valid;
import lombok.AllArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.stream.Collectors;

/**
 * SecretController
 * @author Peter Rutschmann
 */
@RestController
@AllArgsConstructor
@RequestMapping("api/secrets")
public class SecretController {

   private SecretService secretService;
   private UserService userService;

   // Salt für Verschlüsselung (könnte auch pro User in DB gespeichert werden)
   private static final String ENCRYPTION_SALT = "TresorApp2024SecureSalt";

   // create secret REST API
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @PostMapping
   public ResponseEntity<String> createSecret2(@Valid @RequestBody NewSecret newSecret, BindingResult bindingResult) {
      //input validation
      if (bindingResult.hasErrors()) {
         List<String> errors = bindingResult.getFieldErrors().stream()
               .map(fieldError -> fieldError.getField() + ": " + fieldError.getDefaultMessage())
               .collect(Collectors.toList());
         System.out.println("SecretController.createSecret " + errors);

         JsonArray arr = new JsonArray();
         errors.forEach(arr::add);
         JsonObject obj = new JsonObject();
         obj.add("message", arr);
         String json = new Gson().toJson(obj);

         System.out.println("SecretController.createSecret, validation fails: " + json);
         return ResponseEntity.badRequest().body(json);
      }
      System.out.println("SecretController.createSecret, input validation passed");

      User user = userService.findByEmail(newSecret.getEmail());
      if (user == null) return ResponseEntity.notFound().build();




      // Verschlüsselung: EncryptUtil mit User-Passwort und Salt initialisieren
      EncryptUtil encryptUtil = new EncryptUtil(newSecret.getEncryptPassword(), ENCRYPTION_SALT);
      String encryptedContent = encryptUtil.encrypt(newSecret.getContent().toString());
      System.out.println("SecretController.createSecret: content encrypted");

      //transfer secret
      Secret secret = new Secret(
            null,
            user.getId(),
            encryptedContent  // Verschlüsselter Inhalt
      );
      //save secret in db
      secretService.createSecret(secret);
      System.out.println("SecretController.createSecret, secret saved in db (encrypted)");
      JsonObject obj = new JsonObject();
      obj.addProperty("answer", "Secret saved");
      String json = new Gson().toJson(obj);
      System.out.println("SecretController.createSecret " + json);
      return ResponseEntity.accepted().body(json);
   }

   // Build Get Secrets by userId REST API
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @PostMapping("/byuserid")
   public ResponseEntity<List<Secret>> getSecretsByUserId(@Valid @RequestBody EncryptCredentials credentials, BindingResult bindingResult) {
      System.out.println("SecretController.getSecretsByUserId " + credentials);

      // Validation check
      if (bindingResult.hasErrors()) {
         System.out.println("SecretController.getSecretsByUserId: validation failed");
         return ResponseEntity.badRequest().build();
      }

      User user = userService.getUserById(credentials.getUserId());
      if (user == null) {
         System.out.println("SecretController.getSecretsByUserId user not found");
         return ResponseEntity.notFound().build();
      }

      List<Secret> secrets = secretService.getSecretsByUserId(credentials.getUserId());
      if (secrets.isEmpty()) {
         System.out.println("SecretController.getSecretsByUserId secret isEmpty");
         return ResponseEntity.notFound().build();
      }




      // Entschlüsselung: Alle Secrets entschlüsseln
      try {
         EncryptUtil encryptUtil = new EncryptUtil(credentials.getEncryptPassword(), ENCRYPTION_SALT);
         for (Secret secret : secrets) {
            try {
               String decryptedContent = encryptUtil.decrypt(secret.getContent());
               secret.setContent(decryptedContent);
            } catch (Exception e) {
               System.out.println("SecretController.getSecretsByUserId: decryption failed for secret " + secret.getId());
               secret.setContent("ERROR: Could not decrypt (wrong password?)");
            }
         }
         System.out.println("SecretController.getSecretsByUserId: secrets decrypted");
      } catch (Exception e) {
         System.out.println("SecretController.getSecretsByUserId: encryption initialization failed - " + e.getMessage());
         return ResponseEntity.badRequest().build();
      }

      System.out.println("SecretController.getSecretsByUserId " + secrets);
      return ResponseEntity.ok(secrets);
   }

   // Build Get Secrets by email REST API
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @PostMapping("/byemail")
   public ResponseEntity<List<Secret>> getSecretsByEmail(@Valid @RequestBody EncryptCredentials credentials, BindingResult bindingResult) {
      System.out.println("SecretController.getSecretsByEmail " + credentials);

      // Validation check
      if (bindingResult.hasErrors()) {
         System.out.println("SecretController.getSecretsByEmail: validation failed");
         return ResponseEntity.badRequest().build();
      }

      User user = userService.findByEmail(credentials.getEmail());
      if (user == null) {
         System.out.println("SecretController.getSecretsByEmail: user not found");
         return ResponseEntity.notFound().build();
      }

      List<Secret> secrets = secretService.getSecretsByUserId(user.getId());
      if (secrets.isEmpty()) {
         System.out.println("SecretController.getSecretsByEmail secret isEmpty");
         return ResponseEntity.notFound().build();
      }

      // Entschlüsselung: Alle Secrets entschlüsseln
      try {
         EncryptUtil encryptUtil = new EncryptUtil(credentials.getEncryptPassword(), ENCRYPTION_SALT);
         for (Secret secret : secrets) {
            try {
               String decryptedContent = encryptUtil.decrypt(secret.getContent());
               secret.setContent(decryptedContent);
            } catch (Exception e) {
               System.out.println("SecretController.getSecretsByEmail: decryption failed for secret " + secret.getId());
               secret.setContent("ERROR: Could not decrypt (wrong password?)");
            }
         }
         System.out.println("SecretController.getSecretsByEmail: secrets decrypted");
      } catch (Exception e) {
         System.out.println("SecretController.getSecretsByEmail: encryption initialization failed - " + e.getMessage());
         return ResponseEntity.badRequest().build();
      }

      System.out.println("SecretController.getSecretsByEmail " + secrets);
      return ResponseEntity.ok(secrets);
   }

   // Build Get All Secrets REST API
   // http://localhost:8080/api/secrets
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @GetMapping
   public ResponseEntity<List<Secret>> getAllSecrets() {
      List<Secret> secrets = secretService.getAllSecrets();
      return new ResponseEntity<>(secrets, HttpStatus.OK);
   }

   // Build Update Secrete REST API
   // http://localhost:8080/api/secrets/1
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @PutMapping("{id}")
   public ResponseEntity<String> updateSecret(
         @PathVariable("id") Long secretId,
         @Valid @RequestBody NewSecret newSecret,
         BindingResult bindingResult) {
      //input validation
      if (bindingResult.hasErrors()) {
         List<String> errors = bindingResult.getFieldErrors().stream()
               .map(fieldError -> fieldError.getField() + ": " + fieldError.getDefaultMessage())
               .collect(Collectors.toList());
         System.out.println("SecretController.createSecret " + errors);

         JsonArray arr = new JsonArray();
         errors.forEach(arr::add);
         JsonObject obj = new JsonObject();
         obj.add("message", arr);
         String json = new Gson().toJson(obj);

         System.out.println("SecretController.updateSecret, validation fails: " + json);
         return ResponseEntity.badRequest().body(json);
      }

      //get Secret with id
      Secret dbSecrete = secretService.getSecretById(secretId);
      if(dbSecrete == null){
         System.out.println("SecretController.updateSecret, secret not found in db");
         JsonObject obj = new JsonObject();
         obj.addProperty("answer", "Secret not found in db");
         String json = new Gson().toJson(obj);
         System.out.println("SecretController.updateSecret failed:" + json);
         return ResponseEntity.badRequest().body(json);
      }
      User user = userService.findByEmail(newSecret.getEmail());
      if (user == null) return ResponseEntity.notFound().build();

      //check if Secret in db has not same userid
      if(dbSecrete.getUserId() != user.getId()){
         System.out.println("SecretController.updateSecret, not same user id");
         JsonObject obj = new JsonObject();
         obj.addProperty("answer", "Secret has not same user id");
         String json = new Gson().toJson(obj);
         System.out.println("SecretController.updateSecret failed:" + json);
         return ResponseEntity.badRequest().body(json);
      }

      // Prüfen ob Secret mit Passwort entschlüsselt werden kann
      try {
         EncryptUtil encryptUtil = new EncryptUtil(newSecret.getEncryptPassword(), ENCRYPTION_SALT);
         encryptUtil.decrypt(dbSecrete.getContent());
         System.out.println("SecretController.updateSecret: password validation successful");
      } catch (Exception e) {
         System.out.println("SecretController.updateSecret: wrong password");
         JsonObject obj = new JsonObject();
         obj.addProperty("answer", "Wrong password - cannot decrypt existing secret");
         String json = new Gson().toJson(obj);
         return ResponseEntity.badRequest().body(json);
      }

      // Neuen Content verschlüsseln
      EncryptUtil encryptUtil = new EncryptUtil(newSecret.getEncryptPassword(), ENCRYPTION_SALT);
      String encryptedContent = encryptUtil.encrypt(newSecret.getContent().toString());

      //modify Secret in db.
      Secret secret = new Secret(
            secretId,
            user.getId(),
            encryptedContent
      );
      Secret updatedSecret = secretService.updateSecret(secret);
      System.out.println("SecretController.updateSecret, secret updated in db");
      JsonObject obj = new JsonObject();
      obj.addProperty("answer", "Secret updated");
      String json = new Gson().toJson(obj);
      System.out.println("SecretController.updateSecret " + json);
      return ResponseEntity.accepted().body(json);
   }

   // Build Delete Secret REST API
   @CrossOrigin(origins = "${CROSS_ORIGIN}")
   @DeleteMapping("{id}")
   public ResponseEntity<String> deleteSecret(@PathVariable("id") Long secretId) {
      //todo: Some kind of brute force delete, perhaps test first userid and encryptpassword
      secretService.deleteSecret(secretId);
      System.out.println("SecretController.deleteSecret succesfully: " + secretId);
      return new ResponseEntity<>("Secret successfully deleted!", HttpStatus.OK);
   }
}
