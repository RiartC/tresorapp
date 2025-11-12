package ch.bbw.pr.tresorbackend.service;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class PasswordEncryptService {

   private final BCryptPasswordEncoder bCryptPasswordEncoder;

   // Pepper als konstanter Wert (sollte in Produktion aus application.properties kommen)
   private static final String PEPPER = "MySecretPepperValue2024!";

   public PasswordEncryptService() {
      // BCrypt verwendet automatisch Salt (wird bei jedem Hash neu generiert)
      // Strength 12 bedeutet 2^12 Iterationen (guter Kompromiss zwischen Sicherheit und Performance)
      this.bCryptPasswordEncoder = new BCryptPasswordEncoder(12);
   }




   public String hashPassword(String password) {
      if (password == null || password.isEmpty()) {
         throw new IllegalArgumentException("Password cannot be null or empty");
      }

      // Pepper zum Passwort hinzufügen (vor dem Hashen)
      String passwordWithPepper = password + PEPPER;

      // BCrypt hasht das Passwort mit automatisch generiertem Salt
      // Der zurückgegebene Hash enthält: Algorithmus-Info + Cost-Faktor + Salt + Hash
      return bCryptPasswordEncoder.encode(passwordWithPepper);
   }




   public boolean doPasswordMatch(String password, String hashedPassword) {
      if (password == null || hashedPassword == null) {
         return false;
      }

      // Pepper zum Passwort hinzufügen (wie beim Hashen)
      String passwordWithPepper = password + PEPPER;

      // BCrypt vergleicht das Passwort mit dem Hash
      // Dabei wird der Salt automatisch aus hashedPassword extrahiert
      return bCryptPasswordEncoder.matches(passwordWithPepper, hashedPassword);
   }
}
