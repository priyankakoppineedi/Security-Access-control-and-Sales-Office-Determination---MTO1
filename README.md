# Security-Access-control-and-Sales-Office-Determination---MTO1
Security Access control and Sales Office Determination - MTO

<img width="417" height="193" alt="image" src="https://github.com/user-attachments/assets/a0c263fe-a52a-4d65-a574-bd24cd96ae15" />
<img width="280" height="317" alt="image" src="https://github.com/user-attachments/assets/823593f7-a846-4b52-ba22-edff83062554" />
<img width="263" height="230" alt="image" src="https://github.com/user-attachments/assets/fa22eee6-5753-499b-95f1-8756df57cab6" />

DD
<img width="458" height="284" alt="image" src="https://github.com/user-attachments/assets/32812bad-118b-4bc0-bbd4-066fdc822467" />
<img width="523" height="272" alt="image" src="https://github.com/user-attachments/assets/8b08ab53-15f0-449b-b88d-5547dbe369d8" />
<img width="489" height="316" alt="image" src="https://github.com/user-attachments/assets/1c46ef4e-d82f-490e-b72b-192654d2a26b" />
<img width="377" height="294" alt="image" src="https://github.com/user-attachments/assets/8f2e4d4e-9887-4663-a005-b7999beb9a3c" />

Package
<img width="791" height="402" alt="image" src="https://github.com/user-attachments/assets/67735a82-8bd4-4b8f-a339-f7dd7d162bc7" />
<img width="953" height="418" alt="image" src="https://github.com/user-attachments/assets/8cedaf76-dec1-497e-a7ac-6a488721554d" />

**Enhancement **

<img width="957" height="369" alt="image" src="https://github.com/user-attachments/assets/ae492561-78e1-4c73-809a-7b4e00c5e04b" />

<img width="393" height="194" alt="image" src="https://github.com/user-attachments/assets/6c5bceee-70b7-4902-bb51-fcce3cb9a379" />


**Include - ZCOMV_MTO_AUTHORITY_CHECK**

*&---------------------------------------------------------------------*
*& Include          ZCOMV_MTO_AUTHORITY_CHECK                          *
*&---------------------------------------------------------------------*
*&FS ID: ZFSE-00083922                                                 *
*&DD ID: ZDDE-00083923                                                 *
*&---------------------------------------------------------------------*
*&Title:Security Access control and Sales Office                       *
*&     Determination - MTO                                             *
*& Restrict access control based on sales office. It is determined in  *
*&two steps through the ship to party or else through the Buisness Unit*
*&This include is triggered via implicit enhancement                   *
*&in standard include mv45afzz.                                        *
*&ENHANCEMENT : ZCOMV_ENH_MTO_AUTH_CHECK                               *
*&---------------------------------------------------------------------*
*&Change Log:                                                          *
*&---------------------------------------------------------------------*
*& Init.     Who             Date              Text                    *
*& KOPPIKR2 PRIYANKA       02.Apr.2024        Initial version          *
*&                                            CR 1100242947            *
*&---------------------------------------------------------------------*
*  Data declaration
   DATA:     lt_fm1 TYPE fbname.

*  Constant Declaration
   CONSTANTS: lc_incl     TYPE sobj_name VALUE 'ZCOMV_MTO_AUTHORITY_CHECK',
              lc_key_mto1 TYPE zexitkey  VALUE 'VKORG/VTWEG/SPART',
              lc_fslash   TYPE char1     VALUE '/',
              lc_key_mto2 TYPE zexitkey  VALUE 'AUART'.

   DATA(lv_val_mto1) = |{ vbak-vkorg }| & |{ lc_fslash }| & |{ vbak-vtweg }| &
                       |{ lc_fslash }|  & |{ vbak-spart }|.

*  --- User Exit Check ---
   CALL FUNCTION 'ZEXIT_CHECK'
     EXPORTING
       p_include   = lc_incl
       p_key1      = lc_key_mto1
       p_key2      = lc_key_mto2
       p_val1      = lv_val_mto1
       p_val2      = vbak-auart
     CHANGING
       func_module = lt_fm1
     EXCEPTIONS
       not_active  = 1
       OTHERS      = 2.

   IF sy-subrc IS INITIAL.
     LOOP AT lt_fm1 ASSIGNING FIELD-SYMBOL(<fs_fm1>).

       CALL FUNCTION <fs_fm1>
         EXPORTING
           is_vbak  = vbak
           is_vbap  = vbap
           is_xvbap = xvbap
           is_t180  = t180
         TABLES
           t_xvbap  = xvbap[]
           t_xvbpa  = xvbpa[].

     ENDLOOP.
     CLEAR lt_fm1.
   ENDIF.

**FM - ZCOMV_AUTH_CHECK_MTO**

<img width="953" height="428" alt="image" src="https://github.com/user-attachments/assets/0402d4da-cb06-46ac-b15f-ebcbc3d88fc8" />

FUNCTION zcomv_auth_check_mto .
*"----------------------------------------------------------------------
*"*"Local Interface:
*"  IMPORTING
*"     REFERENCE(IS_VBAK) TYPE  VBAK OPTIONAL
*"     REFERENCE(IS_VBAP) TYPE  VBAP OPTIONAL
*"     REFERENCE(IS_XVBAP) TYPE  VBAPVB OPTIONAL
*"     REFERENCE(IS_T180) TYPE  T180 OPTIONAL
*"  TABLES
*"      T_XVBAP STRUCTURE  VBAPVB OPTIONAL
*"      T_XVBPA STRUCTURE  VBPAVB OPTIONAL
*"----------------------------------------------------------------------
*FS ID: ZFSE-00083922                                                  *
*DD ID: ZDDE-00083923                                                  *
*----------------------------------------------------------------------*
*Title:Security Access control and Sales Office                        *
*      Determination - MTO                                             *
* Sales office will be identified from Sales order to validate with    *
* authorization object.                                                *
*This Function Module is triggered via implicit enhancement            *
*ZCOMV_ENH_MTO_AUTH_CHECK from include zcomv_mto_authority_check.      *
*----------------------------------------------------------------------*
* Change Log:                                                          *
* ---------------------------------------------------------------------*
*  Init     |   Name     |    Date          |    Text                  *
* ---------------------------------------------------------------------*
* KOPPIKR2   Priyanka       02.Apr.2024        CR 1100242947           *
*                                               Initial version        *
* KOPPIKR2   Priyanka       10.Jun.2024        CR 1100242947           *
*                                               Defect ID: 8006        *
*                                               Updated the logic for  *
*                                          sales office identification.*
* KOPPIKR2    Priyanka      31.Jul.2024        CR 1100242947           *
*                                               Defect ID: 8719        *
*                                               Updated the logic for  *
*                                restriction on the basis of item level*
*----------------------------------------------------------------------*

  CONSTANTS : lc_prog_name TYPE prog_name  VALUE 'ZCOMV_AUTH_CHECK_MTO',
              lc_actvt_01  TYPE activ_auth VALUE '01',
              lc_actvt_02  TYPE activ_auth VALUE '02',
              lc_we        TYPE char2      VALUE 'WE',
              lc_va01      TYPE tcode      VALUE 'VA01',
              lc_va02      TYPE tcode      VALUE 'VA02',
              lc_vkorg     TYPE fieldname  VALUE 'VKORG',
              lc_vtweg     TYPE fieldname  VALUE 'VTWEG',
              lc_spart     TYPE fieldname  VALUE 'SPART',
              lc_actvt     TYPE fieldname  VALUE 'ACTVT',
              lc_vkbur     TYPE fieldname  VALUE 'VKBUR',
              lc_id        TYPE rvari_vnam VALUE 'MTO_AUTH_OBJ'.

  DATA(ls_xvbpa) = VALUE  #( t_xvbpa[ parvw = lc_we ] OPTIONAL ).

*Fetch Entries from Custom Table
  SELECT prog_name,
         parameter_id,
         value
         INTO TABLE @DATA(lt_param_table)
         FROM zcomv_param_gtec
         WHERE prog_name = @lc_prog_name
         ORDER BY PRIMARY KEY.
  IF sy-subrc IS INITIAL.
    "Check Action
    CASE is_t180-tcode.
      WHEN lc_va01.  "sales order creation
        DATA(lv_actvt) = lc_actvt_01.
      WHEN lc_va02.   "sales order change
        lv_actvt = lc_actvt_02.
    ENDCASE.
    "Checking Authorization for User
    ASSIGN  lt_param_table[ parameter_id = lc_id  ] TO FIELD-SYMBOL(<lfs_param_table>) .
    IF <lfs_param_table> IS ASSIGNED AND <lfs_param_table>-value IS NOT INITIAL .
      IF is_vbak-vkbur IS NOT INITIAL.
        AUTHORITY-CHECK OBJECT <lfs_param_table>-value
        ID lc_vkbur FIELD is_vbak-vkbur
        ID lc_vkorg FIELD is_vbak-vkorg
        ID lc_vtweg FIELD is_vbak-vtweg
        ID lc_spart FIELD is_vbak-spart
        ID lc_actvt FIELD lv_actvt.
        IF sy-subrc NE 0.
          MESSAGE e000(zfse_00083922) WITH is_vbak-vkbur.  " If check fails.
        ENDIF.
      ENDIF.
    ENDIF.

    "Check for multiple line items
    IF ls_xvbpa IS NOT INITIAL.
      SELECT SINGLE vkbur
             INTO  @DATA(lv_salesoff)
             FROM knvv
             WHERE kunnr EQ @ls_xvbpa-kunnr
             AND vkorg   EQ @is_vbak-vkorg
             AND vtweg   EQ @is_vbak-vtweg
             AND spart   EQ @is_vbak-spart.

**if sales office is found check for buisness unit
      IF lv_salesoff IS NOT INITIAL.
        IF t_xvbap[] IS NOT INITIAL.
**Get the zzbunit from mara table
          SELECT  matnr,
                  zzbunit
                 INTO TABLE @DATA(lt_busunit)
                 FROM mara
                 FOR ALL ENTRIES IN @t_xvbap
                 WHERE matnr   = @t_xvbap-matnr.
          IF sy-subrc = 0.
            LOOP AT lt_busunit ASSIGNING FIELD-SYMBOL(<lfs_bsunit>).
              DATA(lv_param)    = VALUE #( lt_param_table[ parameter_id = <lfs_bsunit>-zzbunit ]-value OPTIONAL ).
              IF <lfs_param_table>-value IS NOT INITIAL AND lv_param IS NOT INITIAL.
                AUTHORITY-CHECK OBJECT <lfs_param_table>-value
                ID lc_vkbur FIELD lv_param
                ID lc_vkorg FIELD is_vbak-vkorg
                ID lc_vtweg FIELD is_vbak-vtweg
                ID lc_spart FIELD is_vbak-spart
                ID lc_actvt FIELD lv_actvt.
                IF sy-subrc NE 0.
                  MESSAGE e000(zfse_00083922) WITH lv_param.  " If check fails.
                ENDIF.
              ENDIF.
            ENDLOOP.
          ENDIF.
        ENDIF.
      ENDIF.
    ENDIF.
  ENDIF.
  CLEAR : lv_param,lv_actvt, lv_salesoff.
ENDFUNCTION.

<img width="506" height="339" alt="image" src="https://github.com/user-attachments/assets/d56c88c4-ee5c-4ccb-a80b-0686b9033429" />
<img width="351" height="209" alt="image" src="https://github.com/user-attachments/assets/1a7371d8-c1e3-45f4-9917-18081782d8c0" />
<img width="445" height="269" alt="image" src="https://github.com/user-attachments/assets/b5ecdf2b-821b-4e9d-8543-f811ddfc102e" />
<img width="484" height="242" alt="image" src="https://github.com/user-attachments/assets/61b35e82-cc86-45c7-91e5-fbda91d0f768" />
Message class
<img width="708" height="378" alt="image" src="https://github.com/user-attachments/assets/5eb4c09e-8087-4e09-bddc-9485dbf23998" />

**Authorization Object**
ZCOMV_ZCGT
<img width="908" height="419" alt="image" src="https://github.com/user-attachments/assets/92e80fb8-a942-4b14-aae3-da931e2a712e" />
<img width="854" height="432" alt="image" src="https://github.com/user-attachments/assets/0ed6ad69-8998-41a0-a5eb-2ad251358352" />

ZCOM_VKBUR
<img width="850" height="424" alt="image" src="https://github.com/user-attachments/assets/8594cf20-5a6f-4655-91f3-14cb64eb2129" />

ZEXIT_CHECK
<img width="714" height="401" alt="image" src="https://github.com/user-attachments/assets/9c9c481d-508a-4267-91da-a6b6667bfd34" />


