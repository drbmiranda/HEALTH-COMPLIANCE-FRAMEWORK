export const policyStore = {
  resources: {
    patient_record: {
      default: 'deny',
      allowed_tools: ['get-patient'],
      roles: {
        clinician: {
          purposes: ['treatment', 'operations'],
          allow_fields: [
            'patient_id',
            'full_name',
            'first_name',
            'last_initial',
            'dob',
            'diagnosis',
            'medications',
            'screening_status',
            'notes',
            'grade_level',
          ],
          transform_fields: {},
        },
        school_staff: {
          purposes: ['operations'],
          allow_fields: [
            'patient_id',
            'first_name',
            'last_initial',
            'grade_level',
            'screening_status',
          ],
          transform_fields: {
            first_name: 'MASK',
            patient_id: 'TOKENIZE',
          },
        },
        guardian: {
          purposes: ['treatment', 'support'],
          allow_fields: ['patient_id', 'full_name', 'screening_status'],
          transform_fields: {
            patient_id: 'TOKENIZE',
          },
        },
      },
    },
  },
};

export const fieldClassifications = {
  fields: {
    patient_id: 'SAFE',
    full_name: 'DIRECT_IDENTIFIER',
    first_name: 'QUASI_IDENTIFIER',
    last_initial: 'QUASI_IDENTIFIER',
    dob: 'DIRECT_IDENTIFIER',
    diagnosis: 'CLINICAL',
    medications: 'CLINICAL',
    screening_status: 'SAFE',
    notes: 'CLINICAL',
    grade_level: 'SAFE',
  },
};
