package ch.bbw.pr.tresorbackend.service;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class PasswordEncryptService {

   private final PasswordEncoder passwordEncoder;
   private final String pepper; // z. B. aus application.properties laden

   public PasswordEncryptService() {
      //todo add implementation here
      this.passwordEncoder = new BCryptPasswordEncoder();
      this.pepper = "SuperSecretPepper"; // besser über @Value("${pepper}") injizieren
   }

   public String hashPassword(String password) {
      //todo add implementation here
      // Pepper anfügen, bcrypt generiert Salt automatisch
      return passwordEncoder.encode(password + pepper);
   }

   public boolean matches(String rawPassword, String hashedPassword) {
      return passwordEncoder.matches(rawPassword + pepper, hashedPassword);
   }




   // neui Methode für login verglich
   public boolean doPasswordMatch(String password, String hashedPassword) {
      return matches(password, hashedPassword);
   }
}
