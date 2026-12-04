<!-- Linux --> 

<group name="local,custom_detection,"> 

 

<!-- UC1: SSH brute force (valid users) --> 

<rule id="100100" level="10" frequency="6" timeframe="120"> 

  <if_matched_sid>5760</if_matched_sid> 

  <same_location /> 

  <description>UC1: SSH brute force (valid users) on $(hostname) - 6 failures in 2 min</description> 

  <mitre><id>T1110.001</id></mitre> 

  <group>brute_force,authentication_failures,ssh_bf_detected,</group> 

</rule> 

 

<!-- UC1: SSH brute force (invalid users) --> 

<rule id="100101" level="10" frequency="6" timeframe="120"> 

  <if_matched_sid>5710</if_matched_sid> 

  <same_location /> 

  <description>UC1: SSH brute force (invalid users) on $(hostname) - 6 failures in 2 min</description> 

  <mitre><id>T1110.001</id></mitre> 

  <group>brute_force,authentication_failures,ssh_bf_detected,</group> 

</rule> 

 

<!-- UC2: Successful login after brute force (sequence) --> 

<rule id="100102" level="14" timeframe="300"> 

  <if_sid>5715,5501</if_sid> 

  <if_matched_group>ssh_bf_detected</if_matched_group> 

  <same_location /> 

  <description>UC2: SSH login SUCCESS after brute force on $(hostname) - possible compromise</description> 

  <mitre><id>T1078</id></mitre> 

  <group>suspicious_login,</group> 

</rule> 

 

<!-- UC4: Persistence via cron / authorized_keys / systemd --> 

<rule id="100110" level="11"> 

  <if_sid>550,554</if_sid> 

  <field name="file" type="pcre2">(cron|authorized_keys|/etc/systemd/system/)</field> 

  <description>UC4: Linux persistence file changed: $(file)</description> 

  <mitre><id>T1053.003</id><id>T1098.004</id></mitre> 

  <group>persistence,</group> 

</rule> 

 

 <rule id="100120" level="11"> 

  <if_group>audit</if_group> 

  <field name="audit.key">persistence_cron</field> 

  <description>UC4: Cron persistence - write to cron location ($(audit.file.name))</description> 

  <mitre><id>T1053.003</id></mitre> 

  <group>persistence,</group> 

</rule> 

 

</group> 
